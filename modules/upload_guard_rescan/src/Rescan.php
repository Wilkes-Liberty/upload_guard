<?php

declare(strict_types=1);

namespace Drupal\upload_guard_rescan;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\KeyValueStore\KeyValueFactoryInterface;
use Drupal\Core\KeyValueStore\KeyValueStoreInterface;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Queue\DelayedRequeueException;
use Drupal\Core\Queue\QueueFactory;
use Drupal\Core\Queue\QueueInterface;
use Drupal\Core\State\StateInterface;
use Drupal\Core\StreamWrapper\StreamWrapperManager;
use Drupal\file\FileInterface;
use Drupal\file\FileStorageInterface;
use Drupal\upload_guard\ScannerPool;
use Drupal\upload_guard\UploadPolicy;
use Psr\Log\LoggerInterface;

/**
 * Reviews existing files by ID with the current policy.
 */
final class Rescan {

  private const QUEUE = 'upload_guard_rescan';

  private const STATE = 'upload_guard_rescan.progress';

  private const STORE = 'upload_guard_rescan.verdicts';

  /**
   * Constructs the rescan service.
   */
  public function __construct(
    private readonly UploadPolicy $policy,
    private readonly ScannerPool $pool,
    private readonly EntityTypeManagerInterface $entityTypes,
    private readonly QueueFactory $queues,
    private readonly StateInterface $state,
    private readonly KeyValueFactoryInterface $keyValue,
    private readonly LockBackendInterface $lock,
    private readonly FileSystemInterface $fileSystem,
    private readonly TimeInterface $time,
    private readonly ConfigFactoryInterface $configFactory,
    private readonly LoggerInterface $logger,
    private readonly mixed $audit = NULL,
  ) {}

  /**
   * Starts a new run or resumes an interrupted one and queues the next batch.
   */
  public function start(bool $reset = FALSE): array {
    $progress = $this->progress();
    if ($reset || ($progress['status'] ?? '') !== 'running') {
      $this->verdicts()->deleteAll();
      $this->queue()->deleteQueue();
      $this->queue()->createQueue();
      $progress = [
        'run_id' => bin2hex(random_bytes(16)),
        'status' => 'running',
        'cursor' => 0,
        'counts' => [
          'clean' => 0,
          'rejected' => 0,
          'unchecked' => 0,
        ],
        'started' => $this->time->getCurrentTime(),
        'finished' => NULL,
      ];
      $this->state->set(self::STATE, $progress);
      $this->audit('rescan_started');
    }
    $this->enqueue();
    return $this->sanitize($progress);
  }

  /**
   * Queues one continuation token for the current run.
   */
  public function enqueue(): void {
    $progress = $this->progress();
    if (($progress['status'] ?? '') === 'running' && isset($progress['run_id'])) {
      $this->queue()->createItem($progress['run_id']);
    }
  }

  /**
   * Inspects the next file ID batch. Returns how many files were recorded.
   */
  public function processBatch(): int {
    $lease = max(15, $this->policy->limits()['@seconds'] + 10);
    if (!$this->lock->acquire('upload_guard_rescan.run', $lease)) {
      throw new DelayedRequeueException(min(30, $lease), 'Rescan already in progress.');
    }
    try {
      $progress = $this->progress();
      if (($progress['status'] ?? '') !== 'running') {
        return 0;
      }
      $ids = $this->files()->getQuery()
        ->accessCheck(FALSE)
        ->condition('fid', (int) $progress['cursor'], '>')
        ->sort('fid')
        ->range(0, $this->batchSize())
        ->execute();
      if (!$ids) {
        $this->finish($progress);
        return 0;
      }
      $processed = 0;
      foreach ($ids as $fid) {
        $this->record((int) $fid);
        $processed++;
      }
      return $processed;
    }
    finally {
      $this->lock->release('upload_guard_rescan.run');
    }
  }

  /**
   * Returns the current run without paths or file contents.
   */
  public function progress(): array {
    $progress = $this->state->get(self::STATE);
    return is_array($progress) ? $this->sanitize($progress) : [
      'run_id' => NULL,
      'status' => 'idle',
      'cursor' => 0,
      'counts' => [
        'clean' => 0,
        'rejected' => 0,
        'unchecked' => 0,
      ],
      'started' => NULL,
      'finished' => NULL,
    ];
  }

  /**
   * Returns recorded verdicts without paths or file contents.
   */
  public function reports(): array {
    $rows = array_values($this->verdicts()->getAll());
    usort($rows, static fn(array $a, array $b): int => ($a['fid'] ?? 0) <=> ($b['fid'] ?? 0));
    return array_map($this->sanitizeRow(...), $rows);
  }

  /**
   * Moves rejected files to private storage. Report-only runs never call this.
   */
  public function quarantineRejected(): array {
    $moved = 0;
    $failed = 0;
    foreach ($this->verdicts()->getAll() as $key => $row) {
      $row = is_array($row) ? $row : [];
      if (($row['verdict'] ?? '') !== 'rejected' || !empty($row['quarantined'])) {
        continue;
      }
      $file = $this->files()->load((int) ($row['fid'] ?? 0));
      if (!$file instanceof FileInterface) {
        $failed++;
        continue;
      }
      try {
        $this->relocate($file);
        $row['quarantined'] = TRUE;
        $row['scheme'] = 'private';
        $this->verdicts()->set((string) $key, $this->sanitizeRow($row));
        $moved++;
      }
      catch (\Throwable) {
        $failed++;
      }
    }
    return [
      'quarantined' => $moved,
      'failed' => $failed,
    ];
  }

  /**
   * Removes run state, verdicts and the queue.
   */
  public function purge(): void {
    $this->state->delete(self::STATE);
    $this->verdicts()->deleteAll();
    $this->queue()->deleteQueue();
  }

  /**
   * Records one managed file and advances the cursor only after the verdict.
   */
  private function record(int $fid): void {
    $existing = $this->verdicts()->get((string) $fid);
    if (is_array($existing)) {
      $verdict = isset($existing['verdict']) && is_string($existing['verdict']) ? $existing['verdict'] : 'unchecked';
      $this->advance($fid, $verdict);
      return;
    }
    $file = $this->files()->load($fid);
    if (!$file instanceof FileInterface) {
      $this->store([
        'fid' => $fid,
        'scheme' => '',
        'verdict' => 'unchecked',
        'digest' => NULL,
        'signature' => $this->pool->signature(),
      ]);
      return;
    }
    $uri = (string) $file->getFileUri();
    $scheme = StreamWrapperManager::getScheme($uri);
    $staged = clone $file;
    if (is_string($scheme) && $scheme !== 'temporary') {
      $path = $this->fileSystem->realpath($uri);
      if (is_string($path) && $path !== '' && !str_contains($path, "\0") && !is_link($path) && is_file($path)) {
        $staged->setFileUri($path);
      }
    }
    $result = $this->policy->examine($staged);
    $this->store([
      'fid' => $fid,
      'scheme' => is_string($scheme) ? $scheme : '',
      'verdict' => $result['verdict'],
      'digest' => $result['digest'],
      'signature' => $this->pool->signature(),
    ]);
  }

  /**
   * Writes one sanitized row and then advances the file ID cursor.
   */
  private function store(array $row): void {
    $row = $this->sanitizeRow($row);
    $this->verdicts()->set((string) $row['fid'], $row);
    $this->advance((int) $row['fid'], (string) $row['verdict']);
  }

  /**
   * Updates the last completed file ID after the verdict is stored.
   */
  private function advance(int $fid, ?string $verdict): void {
    $progress = $this->progress();
    $progress['cursor'] = max((int) $progress['cursor'], $fid);
    if ($verdict !== NULL && isset($progress['counts'][$verdict])) {
      $progress['counts'][$verdict]++;
    }
    $this->state->set(self::STATE, $progress);
  }

  /**
   * Marks the run complete and records counts when Audit Chain is present.
   */
  private function finish(array $progress): void {
    if (($progress['status'] ?? '') === 'finished') {
      return;
    }
    $progress['status'] = 'finished';
    $progress['finished'] = $this->time->getCurrentTime();
    $this->state->set(self::STATE, $this->sanitize($progress));
    $this->audit('rescan_finished', is_array($progress['counts'] ?? NULL) ? $progress['counts'] : []);
  }

  /**
   * Moves one rejected file to a private directory using native copy.
   */
  private function relocate(FileInterface $file): void {
    $uri = (string) $file->getFileUri();
    $source = $this->fileSystem->realpath($uri);
    if (!$source || is_link($source) || !is_file($source)) {
      throw new \RuntimeException();
    }
    $directory = 'private://upload-guard-rescan';
    if (!$this->fileSystem->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY)) {
      throw new \RuntimeException();
    }
    $root = $this->fileSystem->realpath($directory);
    if (!$root) {
      throw new \RuntimeException();
    }
    $name = (int) $file->id() . '.bin';
    $destination = $root . DIRECTORY_SEPARATOR . $name;
    if (!copy($source, $destination) || !chmod($destination, 0400)) {
      throw new \RuntimeException();
    }
    $from = hash_file('sha256', $source);
    $to = hash_file('sha256', $destination);
    if (!$from || !$to || !hash_equals($from, $to)) {
      unlink($destination);
      throw new \RuntimeException();
    }
    $file->setFileUri($directory . '/' . $name);
    $file->save();
    if (realpath($source) !== realpath($destination) && is_file($source) && !is_link($source)) {
      unlink($source);
    }
  }

  /**
   * Writes run events through the Audit Chain bridge when it is available.
   */
  private function audit(string $operation, array $counts = []): void {
    if (!is_object($this->audit) || !method_exists($this->audit, 'log')) {
      return;
    }
    try {
      $metadata = [];
      foreach (['clean', 'rejected', 'unchecked'] as $key) {
        if (array_key_exists($key, $counts)) {
          $metadata[$key] = (int) $counts[$key];
        }
      }
      $this->audit->log('upload_guard_rescan', $operation, $metadata);
    }
    catch (\Throwable) {
      try {
        $this->logger->error('Audit Chain could not record a rescan event.');
      }
      catch (\Throwable) {
        // Logging can share the failed store. The rescan result stands.
      }
    }
  }

  /**
   * Keeps only run fields that cannot identify a path or payload.
   */
  private function sanitize(array $progress): array {
    $counts = is_array($progress['counts'] ?? NULL) ? $progress['counts'] : [];
    return [
      'run_id' => isset($progress['run_id']) && is_string($progress['run_id']) ? $progress['run_id'] : NULL,
      'status' => isset($progress['status']) && is_string($progress['status']) ? $progress['status'] : 'idle',
      'cursor' => (int) ($progress['cursor'] ?? 0),
      'counts' => [
        'clean' => (int) ($counts['clean'] ?? 0),
        'rejected' => (int) ($counts['rejected'] ?? 0),
        'unchecked' => (int) ($counts['unchecked'] ?? 0),
      ],
      'started' => isset($progress['started']) ? (int) $progress['started'] : NULL,
      'finished' => isset($progress['finished']) ? (int) $progress['finished'] : NULL,
    ];
  }

  /**
   * Keeps only report fields: file ID, scheme, verdict, digest and signature.
   */
  private function sanitizeRow(array $row): array {
    $scheme = isset($row['scheme']) && is_string($row['scheme']) ? $row['scheme'] : '';
    if ($scheme === '' || str_contains($scheme, '/') || str_contains($scheme, ':') || str_contains($scheme, '\\')) {
      $scheme = '';
    }
    $verdict = isset($row['verdict']) && is_string($row['verdict']) ? $row['verdict'] : 'unchecked';
    if (!in_array($verdict, ['clean', 'rejected', 'unchecked'], TRUE)) {
      $verdict = 'unchecked';
    }
    $digest = isset($row['digest']) && is_string($row['digest']) && preg_match('/^[a-f0-9]{64}$/D', $row['digest'])
      ? $row['digest']
      : NULL;
    $signature = isset($row['signature']) && is_string($row['signature']) ? $row['signature'] : '';
    $clean = [
      'fid' => (int) ($row['fid'] ?? 0),
      'scheme' => $scheme,
      'verdict' => $verdict,
      'digest' => $digest,
      'signature' => $signature,
    ];
    if (!empty($row['quarantined'])) {
      $clean['quarantined'] = TRUE;
    }
    return $clean;
  }

  /**
   * Returns the configured batch size, clamped to 1–100 files.
   */
  private function batchSize(): int {
    return max(1, min(100, (int) $this->configFactory->get('upload_guard_rescan.settings')->get('batch_size') ?: 25));
  }

  /**
   * Returns file storage.
   */
  private function files(): FileStorageInterface {
    return $this->entityTypes->getStorage('file');
  }

  /**
   * Returns the verdict store.
   */
  private function verdicts(): KeyValueStoreInterface {
    return $this->keyValue->get(self::STORE);
  }

  /**
   * Returns the rescan queue.
   */
  private function queue(): QueueInterface {
    return $this->queues->get(self::QUEUE, TRUE);
  }

}

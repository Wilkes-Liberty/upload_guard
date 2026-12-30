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

  private const LOCK = 'upload_guard_rescan.run';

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
    if (!$this->lock->acquire(self::LOCK, $this->lockLease())) {
      throw new \RuntimeException('Rescan already in progress.');
    }
    try {
      $progress = $this->progress();
      if ($reset || !in_array($progress['status'] ?? '', ['running'], TRUE)) {
        $progress = [
          'run_id' => bin2hex(random_bytes(16)),
          'status' => 'resetting',
          'cursor' => 0,
          'through' => $this->ceiling(),
          'counts' => [
            'clean' => 0,
            'rejected' => 0,
            'unchecked' => 0,
          ],
          'started' => $this->time->getCurrentTime(),
          'finished' => NULL,
        ];
        // Mark the run resetting before clearing verdicts. A crash here makes
        // the next start begin again instead of reusing leftover verdicts.
        $this->state->set(self::STATE, $progress);
        $this->verdicts()->deleteAll();
        $this->queue()->deleteQueue();
        $this->queue()->createQueue();
        $progress['status'] = 'running';
        $this->state->set(self::STATE, $progress);
        $this->audit('rescan_started', $progress['counts']);
      }
      $this->enqueue();
      return $this->sanitize($progress);
    }
    finally {
      $this->lock->release(self::LOCK);
    }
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
    $lease = $this->lockLease();
    if (!$this->lock->acquire(self::LOCK, $lease)) {
      throw new DelayedRequeueException(min(30, (int) $lease), 'Rescan already in progress.');
    }
    try {
      $progress = $this->progress();
      if (($progress['status'] ?? '') !== 'running') {
        return 0;
      }
      $ids = $this->files()->getQuery()
        ->accessCheck(FALSE)
        ->condition('fid', (int) $progress['cursor'], '>')
        ->condition('fid', (int) $progress['through'], '<=')
        ->sort('fid')
        ->range(0, $this->batchSize())
        ->execute();
      if (!$ids) {
        $this->finish($progress);
        return 0;
      }
      $processed = 0;
      foreach ($ids as $fid) {
        if (!$this->lock->acquire(self::LOCK, $lease)) {
          throw new DelayedRequeueException(min(30, (int) $lease), 'Rescan lock expired.');
        }
        $this->record((int) $fid);
        $processed++;
        if (!$this->lock->acquire(self::LOCK, $lease)) {
          throw new DelayedRequeueException(min(30, (int) $lease), 'Rescan lock expired.');
        }
      }
      return $processed;
    }
    finally {
      $this->lock->release(self::LOCK);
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
      'through' => 0,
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
    if (!$this->lock->acquire(self::LOCK, $this->lockLease())) {
      throw new \RuntimeException('Rescan already in progress.');
    }
    try {
      $moved = 0;
      $failed = 0;
      foreach ($this->verdicts()->getAll() as $key => $row) {
        if (!$this->lock->acquire(self::LOCK, $this->lockLease())) {
          throw new \RuntimeException('Rescan lock expired.');
        }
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
          $this->relocate($file, (string) $key, $row);
          $row = $this->verdicts()->get((string) $key);
          $row = is_array($row) ? $row : [];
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
    finally {
      $this->lock->release(self::LOCK);
    }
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
    $local = is_string($scheme) ? $this->unresolvedPath($uri) : NULL;
    if (is_string($scheme) && ($local === NULL || is_link($local))) {
      $this->store([
        'fid' => $fid,
        'scheme' => $scheme,
        'verdict' => 'unchecked',
        'digest' => NULL,
        'signature' => $this->pool->signature(),
      ]);
      return;
    }
    // inspect() is the upload-validation wrapper around examine(). Rescan
    // needs the machine verdict and digest, so it uses the same inspect path.
    $staged = clone $file;
    if (is_string($local) && is_file($local)) {
      $staged->setFileUri($local);
    }
    $result = $this->policy->examine($staged);
    if (!empty($result['retry'])) {
      throw new DelayedRequeueException(5, 'Scan slots are busy.');
    }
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
   *
   * The original URI is stored on the verdict row before the file entity
   * changes, so a retry can finish a move that saved the new URI and then
   * stopped before the public copy was removed.
   */
  private function relocate(FileInterface $file, string $key, array $row): void {
    $destinationUri = 'private://upload-guard-rescan/' . (int) $file->id() . '.bin';
    $currentUri = (string) $file->getFileUri();
    $originUri = $currentUri !== $destinationUri ? $currentUri : $this->storedOrigin($row, $destinationUri);
    if ($originUri === '' || str_contains($originUri, "\0")) {
      throw new \RuntimeException();
    }
    $row['origin_uri'] = $originUri;
    $this->verdicts()->set($key, $row);

    $directory = 'private://upload-guard-rescan';
    if (!$this->fileSystem->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY)) {
      throw new \RuntimeException();
    }
    $root = $this->fileSystem->realpath($directory);
    if (!$root) {
      throw new \RuntimeException();
    }
    $destination = $root . DIRECTORY_SEPARATOR . (int) $file->id() . '.bin';
    $source = $this->localPath($originUri);
    $alreadyMoved = $currentUri === $destinationUri;
    if (is_link($destination) || !$this->insideRoot($destination, $root)) {
      throw new \RuntimeException();
    }

    if (!$alreadyMoved) {
      if ($source === NULL) {
        throw new \RuntimeException();
      }
      if (is_file($destination)) {
        chmod($destination, 0600);
      }
      if (!copy($source, $destination) || !$this->sealCopy($destination)) {
        throw new \RuntimeException();
      }
      $from = hash_file('sha256', $source);
      $to = hash_file('sha256', $destination);
      if (!$from || !$to || !hash_equals($from, $to)) {
        chmod($destination, 0600);
        unlink($destination);
        throw new \RuntimeException();
      }
      $file->setFileUri($destinationUri);
      $file->save();
    }
    elseif (!is_file($destination)) {
      throw new \RuntimeException();
    }

    $leftover = $this->unresolvedPath($originUri);
    if ($leftover === NULL || is_link($leftover)) {
      throw new \RuntimeException();
    }
    if (is_file($leftover)) {
      $originReal = realpath($leftover);
      $destinationReal = realpath($destination);
      if (!is_string($originReal) || !is_string($destinationReal)) {
        throw new \RuntimeException();
      }
      if ($originReal !== $destinationReal) {
        $leftoverHash = hash_file('sha256', $leftover);
        $destinationHash = hash_file('sha256', $destination);
        if (!is_string($leftoverHash) || !is_string($destinationHash) || !hash_equals($destinationHash, $leftoverHash)) {
          throw new \RuntimeException();
        }
        if (!@unlink($leftover) || is_file($leftover) || is_link($leftover)) {
          throw new \RuntimeException();
        }
      }
    }
  }

  /**
   * Returns a stored origin URI that is not the quarantine destination.
   */
  private function storedOrigin(array $row, string $destinationUri): string {
    $origin = isset($row['origin_uri']) && is_string($row['origin_uri']) ? $row['origin_uri'] : '';
    if ($origin === '' || $origin === $destinationUri || str_contains($origin, "\0")) {
      return '';
    }
    return $origin;
  }

  /**
   * Rechecks the file after the write before restricting it to owner reads.
   */
  private function sealCopy(string $path): bool {
    clearstatcache(TRUE, $path);
    return !is_link($path) && is_file($path) && chmod($path, 0400);
  }

  /**
   * Resolves a local regular file path, or NULL when the URI is unusable.
   */
  private function localPath(string $uri): ?string {
    $path = $this->unresolvedPath($uri);
    if ($path === NULL || is_link($path) || !is_file($path)) {
      return NULL;
    }
    $scheme = StreamWrapperManager::getScheme($uri);
    $root = is_string($scheme) ? $this->fileSystem->realpath($scheme . '://') : FALSE;
    if (!is_string($root) || !$this->insideRoot($path, $root)) {
      return NULL;
    }
    return $path;
  }

  /**
   * Returns the local path for a URI without following a final symlink.
   */
  private function unresolvedPath(string $uri): ?string {
    if ($uri === '' || str_contains($uri, "\0")) {
      return NULL;
    }
    $scheme = StreamWrapperManager::getScheme($uri);
    $target = StreamWrapperManager::getTarget($uri);
    if (!is_string($scheme) || $scheme === '' || !is_string($target) || $target === '') {
      return NULL;
    }
    if (str_starts_with($target, '/') || str_contains($target, '\\')) {
      return NULL;
    }
    if (!in_array($scheme, ['public', 'private', 'temporary'], TRUE)) {
      return NULL;
    }
    $root = $this->fileSystem->realpath($scheme . '://');
    if (!is_string($root) || $root === '') {
      return NULL;
    }
    $path = $root;
    foreach (explode('/', $target) as $part) {
      if ($part === '' || $part === '.' || $part === '..') {
        return NULL;
      }
      $path .= DIRECTORY_SEPARATOR . $part;
      if (is_link($path)) {
        return NULL;
      }
    }
    return $path;
  }

  /**
   * Returns whether a resolved path stays inside a stream root.
   */
  private function insideRoot(string $path, string $root): bool {
    $base = realpath($root);
    if (!is_string($base)) {
      return FALSE;
    }
    $resolved = realpath($path);
    if (!is_string($resolved)) {
      $resolved = realpath(dirname($path));
    }
    if (!is_string($resolved)) {
      return FALSE;
    }
    return $resolved === $base || str_starts_with($resolved, $base . DIRECTORY_SEPARATOR);
  }

  /**
   * Returns a lock lifetime that covers every file in one batch.
   */
  private function lockLease(): float {
    $seconds = $this->policy->limits()['@seconds'] + 120;
    return (float) max(60, $this->batchSize() * $seconds);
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
      $this->audit->log('upload_guard', $operation, $metadata);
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
      'through' => (int) ($progress['through'] ?? 0),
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
   * Returns the highest managed file ID present when the run started.
   *
   * Later uploads stay out of this inventory, matching Content Doctor's
   * bounded resume: a busy site cannot keep extending an in-flight scan.
   */
  private function ceiling(): int {
    $ids = $this->files()->getQuery()
      ->accessCheck(FALSE)
      ->sort('fid', 'DESC')
      ->range(0, 1)
      ->execute();
    return (int) (reset($ids) ?: 0);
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

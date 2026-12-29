<?php

declare(strict_types=1);

namespace Drupal\upload_guard_quarantine;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\KeyValueStore\KeyValueExpirableFactoryInterface;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Queue\DelayedRequeueException;
use Drupal\Core\Queue\QueueFactory;
use Drupal\Core\Site\Settings;
use Drupal\upload_guard\DecisionEmitter;
use Drupal\upload_guard\Event\GuardDecisionEvent;
use Drupal\upload_guard\UploadPolicy;
use Drupal\upload_guard_storage\VerifiedWriter;

/**
 * Stages untrusted streams outside Drupal's download and file entity paths.
 */
final class Quarantine {

  private const QUEUE = 'upload_guard_quarantine';

  /**
   * Constructs the intake service.
   */
  public function __construct(
    private readonly UploadPolicy $policy,
    private readonly VerifiedWriter $writer,
    private readonly QueueFactory $queues,
    private readonly KeyValueExpirableFactoryInterface $records,
    private readonly LockBackendInterface $lock,
    private readonly TimeInterface $time,
    private readonly FileSystemInterface $files,
    private readonly ?DecisionEmitter $emitter = NULL,
  ) {}

  /**
   * Accepts a caller-owned stream and returns an opaque tracking identifier.
   */
  public function submit(mixed $stream, ?int $expected = NULL): string {
    $limit = $this->policy->limits()['@bytes'];
    if (!is_resource($stream) || get_resource_type($stream) !== 'stream' || $limit < 1 || $limit > 1073741824) {
      throw new \InvalidArgumentException();
    }
    $id = bin2hex(random_bytes(24));
    $path = $this->directory() . '/upload-guard-' . $id;
    $output = fopen($path, 'xb');
    if (!$output) {
      throw new \RuntimeException('Intake storage unavailable.');
    }
    try {
      try {
        // A completed file copy can leave EOF unset until the next read.
        $size = stream_copy_to_stream($stream, $output, $limit + 1);
        if (!$size || $size > $limit || ($expected !== NULL && $size !== $expected) || (fread($stream, 1) !== '' || !feof($stream)) || !fflush($output) || !chmod($path, 0400)) {
          throw new \RuntimeException('Incomplete or oversized submission.');
        }
      }
      finally {
        fclose($output);
      }
      $digest = hash_file('sha256', $path);
      if (!$digest) {
        throw new \RuntimeException('Cannot identify the submission.');
      }
      $this->records->get(self::QUEUE)->setWithExpire($id, [
        'state' => 'pending',
        'digest' => $digest,
        'expires' => $this->time->getCurrentTime() + 86400,
      ], 86400);
      if (!$this->queues->get(self::QUEUE, TRUE)->createItem($id)) {
        throw new \RuntimeException('Cannot queue the submission.');
      }
      return $id;
    }
    catch (\Throwable $exception) {
      $this->records->get(self::QUEUE)->delete($id);
      unlink($path);
      throw $exception;
    }
  }

  /**
   * Returns only the decision and, on success, the private destination.
   */
  public function status(string $id): array {
    $record = $this->records->get(self::QUEUE)->get($id);
    return $record ? array_intersect_key($record, ['state' => TRUE, 'uri' => TRUE]) : ['state' => 'unknown'];
  }

  /**
   * Processes one item. Duplicate deliveries cannot replace published files.
   */
  public function process(string $id): void {
    if (!preg_match('/^[a-f0-9]{48}$/D', $id)) {
      return;
    }
    // Match the scan deadline so a crashed worker does not hold the item for
    // an hour. Another worker must retry instead of deleting the queue job.
    $lease = max(15, $this->policy->limits()['@seconds'] + 10);
    if (!$this->lock->acquire(self::QUEUE . $id, $lease)) {
      throw new DelayedRequeueException(min(30, $lease), 'Inspection already in progress.');
    }
    try {
      $store = $this->records->get(self::QUEUE);
      $record = $store->get($id);
      if (($record['state'] ?? NULL) !== 'pending') {
        return;
      }
      $path = $this->directory() . '/upload-guard-' . $id;
      $decision = ['state' => 'withheld'];
      $bytes = is_file($path) ? filesize($path) : FALSE;
      try {
        $directory = 'private://upload-guard-approved';
        if ($record['expires'] <= $this->time->getCurrentTime() || is_link($path) || !is_file($path) || !$this->files->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY)) {
          throw new \RuntimeException();
        }
        // Verify the retained snapshot against the intake digest, avoiding a
        // check of one path followed by publication of a second read.
        $uri = $directory . '/' . $id . '.bin';
        $this->writer->publishIntake($path, $record['digest'], $uri);
        $decision = ['state' => 'approved', 'uri' => $uri];
      }
      catch (\Throwable) {
        // An ambiguous write or scanner outage also requires resubmission.
      }
      $store->setWithExpire($id, $decision, 86400);
      $this->emitter?->emit(
        GuardDecisionEvent::QUARANTINE,
        $decision['state'] === 'approved' ? GuardDecisionEvent::APPROVED : GuardDecisionEvent::WITHHELD,
        'upload_guard.quarantine',
        'private',
        GuardDecisionEvent::bucket(is_int($bytes) ? $bytes : NULL),
      );
      if (is_file($path) && !is_link($path)) {
        unlink($path);
      }
    }
    finally {
      $this->lock->release(self::QUEUE . $id);
    }
  }

  /**
   * Removes expired intake files, including interrupted queue submissions.
   */
  public function expire(): void {
    if (!Settings::get('upload_guard_quarantine_directory')) {
      return;
    }
    foreach (new \DirectoryIterator($this->directory()) as $file) {
      if (preg_match('/^upload-guard-[a-f0-9]{48}$/D', $file->getFilename()) && !$file->isLink() && $file->isFile() && $file->getMTime() < $this->time->getCurrentTime() - 86400) {
        unlink($file->getPathname());
      }
    }
  }

  /**
   * Requires a dedicated local directory inaccessible through web storage.
   */
  private function directory(): string {
    $path = Settings::get('upload_guard_quarantine_directory');
    if (!is_string($path) || realpath($path) !== $path || !is_dir($path) || !is_writable($path) || (fileperms($path) & 0077)) {
      throw new \RuntimeException('Configure a private quarantine directory.');
    }
    foreach ([DRUPAL_ROOT, $this->files->realpath('private://'), $this->files->realpath('public://')] as $root) {
      if ($root && str_starts_with($path . '/', $root . '/')) {
        throw new \RuntimeException('Isolate the quarantine directory.');
      }
    }
    return $path;
  }

}

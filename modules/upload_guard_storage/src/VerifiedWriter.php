<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\Core\File\Exception\FileExistsException;
use Drupal\Core\File\Exception\FileWriteException;
use Drupal\Core\File\FileExists;
use Drupal\Core\File\FileSystemInterface;
use Drupal\file\Entity\File;
use Drupal\upload_guard\DecisionEmitter;
use Drupal\upload_guard\Event\GuardDecisionEvent;
use Drupal\upload_guard\UploadPolicy;

/**
 * Shared publication boundary for uploads, managed files and direct writes.
 */
final class VerifiedWriter {

  /**
   * Snapshot bound to the active upload-handler call.
   */
  private ?VerifiedSnapshot $pending = NULL;

  /**
   * Whether the bound upload may replace an existing destination.
   */
  private bool $replace = FALSE;

  /**
   * Constructs the writer.
   */
  public function __construct(
    private readonly FileSystemInterface $fs,
    private readonly UploadPolicy $policy,
    private readonly ?RemoteStorageInterface $remote,
    private readonly ?DecisionEmitter $emitter = NULL,
  ) {}

  /**
   * Associates a scan snapshot with filesystem writes for this request.
   */
  public function bindUpload(VerifiedSnapshot $snapshot, bool $replace): void {
    if ($this->pending !== NULL) {
      throw new FileWriteException('Nested uploads are not supported.');
    }
    $this->pending = $snapshot;
    $this->replace = $replace;
  }

  /**
   * Clears the in-flight upload snapshot after success or failure.
   */
  public function unbindUpload(): void {
    $this->pending = NULL;
    $this->replace = FALSE;
  }

  /**
   * Publishes the bound scan snapshot instead of an unverified write.
   *
   * @return bool
   *   TRUE when this write was the verified upload publication.
   */
  public function publishBoundUpload(string $uri): bool {
    if ($this->pending === NULL || !$this->pending->isRetained()) {
      return FALSE;
    }
    $this->pending->publish($this->fs, $uri, $this->replace, $this->remote);
    return TRUE;
  }

  /**
   * Publishes an upload already inspected during file validation.
   */
  public function publish(VerifiedSnapshot $snapshot, string $uri, bool $replace): void {
    $snapshot->publish($this->fs, $uri, $replace, $this->remote);
  }

  /**
   * Accepts raw bytes or an open, readable stream at its current position.
   *
   * The caller owns the stream. No destination is opened before inspection.
   */
  public function write(mixed $data, string $destination, FileExists|int $fileExists = FileExists::Rename, ?int $expected = NULL): string {
    $target = $destination;
    $bytes = is_string($data) ? strlen($data) : $expected;
    try {
      $destination = $this->destinationUri($destination);
      $target = $destination;
      $this->checkUri($destination);
      if (is_int($fileExists) && !in_array($fileExists, [0, 1, 2], TRUE)) {
        throw new FileWriteException('Unknown file collision policy.');
      }
      if (is_dir($destination)) {
        throw new FileWriteException('Provide a filename for the destination.');
      }
      $uri = $this->fs->getDestinationFilename($destination, $fileExists);
      if ($uri === FALSE) {
        throw new FileExistsException('The destination already exists.');
      }
      $pending = new VerifiedSnapshot();
      try {
        $this->inspectData($data, basename($uri), $pending->retain(...), $expected);
        $this->publish($pending, $uri, $fileExists === FileExists::Replace || $fileExists === 1);
        $this->fs->chmod($uri);
        return $uri;
      }
      finally {
        $pending->release();
      }
    }
    catch (FileWriteException $exception) {
      $this->emitRefusal($target, $bytes);
      throw $exception;
    }
  }

  /**
   * Publishes a queued local input only if its original digest still matches.
   */
  public function publishIntake(string $path, string $expected, string $uri): void {
    $this->checkUri($uri);
    if (!str_starts_with($uri, 'private://') || realpath($path) !== $path || !is_file($path)) {
      throw new FileWriteException('Expected a private intake destination and local source.');
    }
    $file = File::create(['uri' => $path, 'filename' => basename($path)]);
    $snapshot = new VerifiedSnapshot();
    try {
      $error = $this->policy->inspect($file, static function (string $path, string $digest) use ($expected, $snapshot): void {
        if (!hash_equals($expected, $digest)) {
          throw new FileWriteException('Intake bytes changed.');
        }
        $snapshot->retain($path, $digest);
      });
      if ($error !== NULL) {
        throw new FileWriteException($error);
      }
      $this->publish($snapshot, $uri, FALSE);
      $this->fs->chmod($uri);
    }
    finally {
      $snapshot->release();
    }
  }

  /**
   * Reads an authorized private object once and hands off only scanned bytes.
   *
   * Callers must complete access checks before invoking this method.
   */
  public function inspectPrivate(string $uri, \Closure $onClean): void {
    $target = $uri;
    $bytes = NULL;
    try {
      $this->checkUri($uri);
      if (!str_starts_with($uri, 'private://')) {
        throw new FileWriteException('Expected a supported private object.');
      }
      if (!$this->remote?->supports($uri)) {
        // Require a canonical path inside the configured private directory.
        $root = $this->fs->realpath('private://');
        $path = $this->fs->realpath($uri);
        if (!$root || !$path || $path !== $root . '/' . substr($uri, 10) || realpath($path) !== $path || is_link($uri) || !is_file($path)) {
          throw new FileWriteException('The private path cannot be verified.');
        }
        $uri = $path;
      }
      clearstatcache(TRUE, $uri);
      $size = filesize($uri);
      $bytes = is_int($size) ? $size : NULL;
      if (!$size || $size > $this->policy->limits()['@bytes']) {
        throw new FileWriteException('The object is unavailable or exceeds the limit.');
      }
      $input = fopen($uri, 'rb');
      if (!$input) {
        throw new FileWriteException('Cannot read the private object.');
      }
      try {
        $this->inspectData($input, basename($uri), $onClean, $size);
      }
      finally {
        fclose($input);
      }
    }
    catch (FileWriteException $exception) {
      $this->emitRefusal($target, $bytes);
      throw $exception;
    }
  }

  /**
   * Bounds temporary storage and refuses incomplete streams before scanning.
   */
  private function inspectData(mixed $data, string $name, \Closure $onClean, ?int $expected = NULL): void {
    $maximum = $this->policy->limits()['@bytes'];
    if ($maximum < 1 || $maximum > 1073741824) {
      throw new FileWriteException('File inspection is unavailable.');
    }
    $path = tempnam(sys_get_temp_dir(), 'upload-import-');
    if (!$path) {
      throw new FileWriteException('Cannot stage the import.');
    }
    try {
      if (str_starts_with($path, DRUPAL_ROOT . DIRECTORY_SEPARATOR)) {
        throw new FileWriteException('An external temporary directory is required.');
      }
      if (is_resource($data) && get_resource_type($data) === 'stream') {
        $output = fopen($path, 'wb');
        if (!$output) {
          throw new FileWriteException('Cannot stage the stream.');
        }
        try {
          // A completed file copy can leave EOF unset until the next read.
          $size = stream_copy_to_stream($data, $output, $maximum + 1);
          if (!$size || $size > $maximum || ($expected !== NULL && $size !== $expected) || (fread($data, 1) !== '' || !feof($data)) || !fflush($output)) {
            throw new FileWriteException('The stream was incomplete or exceeded the limit.');
          }
        }
        finally {
          fclose($output);
        }
      }
      elseif (!is_string($data) || $data === '' || strlen($data) > $maximum || file_put_contents($path, $data) !== strlen($data)) {
        throw new FileWriteException('The data could not be staged within the scan limit.');
      }
      $file = File::create(['uri' => $path, 'filename' => $name]);
      $error = $this->policy->inspect($file, $onClean);
      if ($error !== NULL) {
        throw new FileWriteException($error);
      }
    }
    finally {
      unlink($path);
    }
  }

  /**
   * Copies through a bounded scan. Removes a local source only after success.
   */
  public function transfer(string $source, string $destination, FileExists|int $fileExists, bool $move): string {
    if (str_contains($source, '://')) {
      $this->checkUri($source);
    }
    $destination = $this->destinationUri($destination);
    $this->checkUri($destination, TRUE);
    if (is_dir($destination)) {
      $destination .= (str_ends_with($destination, '/') ? '' : '/') . basename($source);
    }
    $local = $this->fs->realpath($source);
    if (!$local && ($move || !$this->remote || !$this->remote->supports($source))) {
      throw new FileWriteException('Use an approved source. Remote moves require version-aware deletion.');
    }
    if ($source === $destination || ($local && (is_link($source) || !is_file($local) || $local === $this->fs->realpath($destination)))) {
      throw new FileWriteException('The source must be a separate regular file.');
    }
    $input = fopen($source, 'rb');
    if (!$input) {
      throw new FileWriteException('Cannot read the source file.');
    }
    try {
      $before = fstat($input);
      $uri = $this->write($input, $destination, $fileExists);
      if ($move) {
        clearstatcache();
        $current = lstat($local);
        if (!$before || !$current || $before['dev'] !== $current['dev']
          || $before['ino'] !== $current['ino'] || $before['size'] !== $current['size']
          || $before['mtime'] !== $current['mtime'] || !$this->fs->unlink($source)) {
          throw new FileWriteException('Published the inspected copy but could not safely remove its source.');
        }
      }
      return $uri;
    }
    finally {
      fclose($input);
    }
  }

  /**
   * Accepts bare file paths only within an existing local storage root.
   */
  private function destinationUri(string $path): string {
    if (str_contains($path, '://')) {
      return $path;
    }
    if (str_contains($path, "\0") || is_link($path) || in_array('..', explode('/', $path), TRUE)) {
      throw new FileWriteException('Use a canonical file destination.');
    }
    $parent = realpath(dirname($path));
    if ($parent !== FALSE) {
      foreach (['private://', 'public://', 'temporary://'] as $scheme) {
        $root = $this->fs->realpath($scheme);
        if ($root && str_starts_with($parent . '/', $root . '/')) {
          return $scheme . substr($parent . '/' . basename($path), strlen($root) + 1);
        }
      }
    }
    throw new FileWriteException('Destination outside the local storage roots.');
  }

  /**
   * Rejects unregistered or untrusted streams before any wrapper I/O.
   */
  private function checkUri(string $uri, bool $directory = FALSE): void {
    if (!preg_match('~^([a-z][a-z0-9+.-]*)://(.*)$~D', $uri, $parts)
      || str_contains($uri, '\\') || str_contains($uri, "\0")
      || (!$directory && str_ends_with($uri, '/'))
      || (!$directory && str_contains($parts[2], '//'))
      || str_starts_with($parts[2], '/')
      || array_intersect(['.', '..'], explode('/', $parts[2]))
      || ($parts[1] === 'translations' && !in_array('translations', stream_get_wrappers(), TRUE))
      || (!in_array($parts[1], VerifiedSnapshot::LOCAL_SCHEMES, TRUE) && !$this->remote?->supports($uri))) {
      throw new FileWriteException('Use a supported storage URI.');
    }
  }

  /**
   * Records a storage refusal without filenames, paths or scanner output.
   */
  private function emitRefusal(string $uri, ?int $bytes): void {
    $this->emitter?->emit(
      GuardDecisionEvent::STORAGE,
      GuardDecisionEvent::REFUSED,
      'upload_guard.storage',
      GuardDecisionEvent::schemeOf($uri),
      GuardDecisionEvent::bucket($bytes),
    );
  }

}

<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\Core\File\Exception\FileExistsException;
use Drupal\Core\File\Exception\FileWriteException;
use Drupal\Core\File\FileSystemInterface;

/**
 * Retains one private link to the scanned inode until core accepts the file.
 */
final class VerifiedSnapshot {

  /**
   * Local destinations that require atomic publication of the scanned bytes.
   */
  public const LOCAL_SCHEMES = ['public', 'private', 'temporary', 'translations'];

  /**
   * Private hard link held until publication or cleanup.
   */
  private ?string $path = NULL;

  /**
   * Digest of the inspected bytes.
   */
  private string $digest = '';

  /**
   * Whether publish() has already written the inspected bytes.
   */
  private bool $published = FALSE;

  /**
   * Keeps the snapshot beyond the scanner's cleanup without copying it.
   */
  public function retain(string $snapshot, string $digest): void {
    $path = $snapshot . '-' . bin2hex(random_bytes(16));
    if ($this->path !== NULL || !link($snapshot, $path)) {
      throw new FileWriteException('Cannot retain the verified upload.');
    }
    $this->path = $path;
    $this->digest = $digest;
  }

  /**
   * Reports whether a scan snapshot is waiting to be published.
   */
  public function isRetained(): bool {
    return $this->path !== NULL;
  }

  /**
   * Reports whether inspected bytes were already published.
   */
  public function wasPublished(): bool {
    return $this->published;
  }

  /**
   * Publishes inspected bytes without a copy fallback or a partial public file.
   */
  public function publish(FileSystemInterface $fs, string $uri, bool $replace, ?RemoteStorageInterface $remote): void {
    if (!$this->path || !preg_match('~^([a-z][a-z0-9+.-]*)://(.+)$~D', $uri, $parts)
      || str_contains($uri, '\\') || str_contains($uri, "\0")
      || array_intersect(['', '.', '..'], explode('/', $parts[2]))) {
      throw new FileWriteException('Verified storage requires a valid file destination.');
    }
    clearstatcache();
    if (is_link($this->path) || !is_file($this->path) || !hash_equals($this->digest, hash_file('sha256', $this->path))) {
      throw new FileWriteException('The inspected file has changed.');
    }
    if ($remote && $remote->supports($uri)) {
      $remote->publish($this->path, $this->digest, $uri, $replace);
      $this->published = TRUE;
      return;
    }
    if (!in_array($parts[1], self::LOCAL_SCHEMES, TRUE)) {
      throw new FileWriteException('No verified storage provider is available.');
    }
    $root = $fs->realpath($parts[1] . '://');
    $target = $root . DIRECTORY_SEPARATOR . $parts[2];
    $directory = dirname($target);
    // Resolve the parent separately. Never follow an existing destination link.
    if (!$root || realpath($directory) !== $directory || is_link($target)
      || $fs->realpath($uri) !== $target
      || stat($directory)['dev'] !== stat($this->path)['dev']) {
      throw new FileWriteException('The destination or inspected file cannot be verified.');
    }
    if ($replace) {
      if (!rename($this->path, $target)) {
        throw new FileWriteException('Unable to publish the verified file.');
      }
      $this->path = NULL;
    }
    elseif (!@link($this->path, $target)) {
      if (file_exists($target)) {
        throw new FileExistsException('The destination already exists.');
      }
      throw new FileWriteException('Unable to publish the verified file.');
    }
    $this->published = TRUE;
    // Drop the staging name before core applies destination permissions.
    $this->release();
  }

  /**
   * Releases the retained link on success, rejection or exception.
   */
  public function release(): void {
    if ($this->path !== NULL) {
      unlink($this->path);
      $this->path = NULL;
    }
  }

}

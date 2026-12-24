<?php

declare(strict_types=1);

namespace Drupal\upload_guard_flysystem;

use Drupal\Core\File\FileExists;
use Drupal\Core\Site\Settings;
use Drupal\upload_guard\UploadPolicy;
use Drupal\upload_guard_storage\VerifiedWriter;

/**
 * Imports from trusted Flysystem mounts without relying on local paths.
 */
final class FlysystemImport {

  /**
   * Injects the optional Drupal Flysystem factory and verified writer.
   */
  public function __construct(
    private readonly ?object $factory,
    private readonly VerifiedWriter $writer,
    private readonly UploadPolicy $policy,
  ) {}

  /**
   * Copies a complete, bounded object without deleting or modifying its source.
   */
  public function copy(string $source, string $destination): string {
    if (!$this->factory || !preg_match('~^([a-z][a-z0-9_-]*)://([^\\\\\x00]+)$~D', $source, $parts)
      || !in_array($parts[1], Settings::get('upload_guard_flysystem_sources', []), TRUE)) {
      throw new \InvalidArgumentException('Choose a configured source.');
    }
    return $this->fromMount($this->factory->getFilesystem($parts[1]), $parts[2], $destination);
  }

  /**
   * Imports from a trusted reader. Callers authorize the mount and key.
   */
  public function fromMount(object $mount, string $key, string $destination): string {
    if (str_contains($key, '\\') || preg_match('/[\x00-\x1f\x7f]/', $key) || array_intersect(['', '.', '..'], explode('/', $key))) {
      throw new \InvalidArgumentException('Choose a canonical object key.');
    }
    $size = method_exists($mount, 'fileSize') ? $mount->fileSize($key) : $mount->getSize($key);
    if (!is_int($size) || $size < 1 || $size > $this->policy->limits()['@bytes']) {
      throw new \RuntimeException('Unknown or excessive source size.');
    }
    $stream = $mount->readStream($key);
    if (!is_resource($stream)) {
      throw new \RuntimeException('The source stream is unavailable.');
    }
    try {
      return $this->writer->write($stream, $destination, FileExists::Error, $size);
    }
    finally {
      fclose($stream);
    }
  }

}

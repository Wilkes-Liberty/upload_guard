<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\Core\File\Exception\FileExistsException;
use Drupal\Core\File\Exception\FileWriteException;
use Drupal\Core\File\FileExists;
use Drupal\file\Entity\File;
use Drupal\file\FileInterface;
use Drupal\file\FileRepository;
use Drupal\upload_guard\UploadPolicy;

/**
 * Extends protection to managed imports and programmatic replacements.
 */
final class VerifiedRepository extends FileRepository {

  /**
   * Shared upload protection service.
   */
  private UploadPolicy $guard;

  /**
   * Injects the guard while preserving core repository dependencies.
   */
  public function setGuard(UploadPolicy $guard): void {
    $this->guard = $guard;
  }

  /**
   * {@inheritdoc}
   */
  public function writeData(string $data, string $destination, FileExists|int $fileExists = FileExists::Rename): FileInterface {
    if (is_int($fileExists)) {
      $fileExists = match ($fileExists) {
        0 => FileExists::Rename,
        1 => FileExists::Replace,
        2 => FileExists::Error,
        default => throw new \InvalidArgumentException('Unknown file collision policy.'),
      };
    }
    if ($data === '' || strlen($data) > $this->guard->limits()['@bytes']
      || !preg_match('~^(public|private|temporary)://.*[^/]$~D', $destination)) {
      throw new FileWriteException('A local filename and data within the scan limit are required.');
    }
    $uri = $this->fileSystem->getDestinationFilename($destination, $fileExists);
    if ($uri === FALSE) {
      throw new FileExistsException('The destination already exists.');
    }
    $path = tempnam(sys_get_temp_dir(), 'upload-import-');
    if (!$path) {
      throw new FileWriteException('Cannot stage the import.');
    }
    $pending = new VerifiedSnapshot();
    try {
      if (str_starts_with($path, DRUPAL_ROOT . DIRECTORY_SEPARATOR) || file_put_contents($path, $data) !== strlen($data)) {
        throw new FileWriteException('Cannot write the import safely.');
      }
      $file = File::create(['uri' => $path, 'filename' => basename($uri)]);
      $error = $this->guard->inspect($file, $pending->retain(...));
      if ($error !== NULL) {
        throw new FileWriteException($error);
      }
      $pending->publish($this->fileSystem, $uri, $fileExists === FileExists::Replace);
      $this->fileSystem->chmod($uri);
      return $this->createOrUpdate($uri, $destination, $fileExists === FileExists::Rename);
    }
    finally {
      $pending->release();
      unlink($path);
    }
  }

}

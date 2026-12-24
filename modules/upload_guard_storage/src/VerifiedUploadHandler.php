<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\Core\File\Exception\FileWriteException;
use Drupal\Core\File\FileExists;
use Drupal\file\Upload\FileUploadHandler;
use Drupal\file\Upload\FileUploadResult;
use Drupal\file\Upload\FormUploadedFile;
use Drupal\file\Upload\UploadedFileInterface;
use Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber;

/**
 * Publishes exactly the bytes accepted during core's validation phase.
 */
final class VerifiedUploadHandler extends FileUploadHandler {

  /**
   * Shared upload protection service.
   */
  private UploadValidationSubscriber $guard;

  /**
   * Publishes the verified snapshot using the configured storage backend.
   */
  private VerifiedWriter $writer;

  /**
   * Snapshot owned by the active handler call.
   */
  private ?VerifiedSnapshot $pending = NULL;

  /**
   * Whether the caller explicitly allows replacement.
   */
  private bool $replace = FALSE;

  /**
   * Injects the validation subscriber across core constructor versions.
   */
  public function setGuard(UploadValidationSubscriber $guard, VerifiedWriter $writer): void {
    $this->guard = $guard;
    $this->writer = $writer;
  }

  /**
   * {@inheritdoc}
   */
  public function handleFileUpload(UploadedFileInterface $uploadedFile, array $validators = [], string $destination = 'temporary://', $fileExists = FileExists::Replace, bool $throw = TRUE): FileUploadResult {
    if ($this->pending) {
      throw new FileWriteException('Nested uploads are not supported.');
    }
    $this->pending = new VerifiedSnapshot();
    $this->replace = $fileExists === FileExists::Replace || $fileExists === 1;
    // Forward the legacy fifth parameter only when supplied on Drupal 10.
    $args = func_get_args();
    try {
      return $this->guard->duringUpload(
        (string) $uploadedFile->getRealPath(),
        $this->pending->retain(...),
        fn() => parent::handleFileUpload(...$args),
      );
    }
    finally {
      $this->pending->release();
      $this->pending = NULL;
    }
  }

  /**
   * {@inheritdoc}
   */
  protected function moveUploadedFile(UploadedFileInterface $uploadedFile, string $uri): bool {
    $source = $uploadedFile->getRealPath();
    if (!$source || !$this->pending || ($uploadedFile instanceof FormUploadedFile && !is_uploaded_file($source))) {
      return FALSE;
    }
    if (realpath($source) === $this->fileSystem->realpath($uri)) {
      return FALSE;
    }
    $this->writer->publish($this->pending, $uri, $this->replace);
    // PHP removes genuine HTTP uploads. Core input streams need cleanup here.
    if (!$uploadedFile instanceof FormUploadedFile && is_file($source) && !is_link($source)) {
      unlink($source);
    }
    return TRUE;
  }

}

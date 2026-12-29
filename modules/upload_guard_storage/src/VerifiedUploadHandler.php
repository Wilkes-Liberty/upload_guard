<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\file\Upload\FileUploadHandlerInterface;
use Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber;

if (!interface_exists(FileUploadHandlerInterface::class)) {
  class_alias(VerifiedUploadHandlerBase::class, VerifiedUploadHandler::class);
  return;
}

/**
 * Decorates any upload handler and publishes only the inspected snapshot.
 */
final class VerifiedUploadHandler extends VerifiedUploadHandlerBase implements FileUploadHandlerInterface {

  /**
   * Constructs the decorator around a FileUploadHandlerInterface inner.
   *
   * @param \Drupal\file\Upload\FileUploadHandlerInterface $inner
   *   The previous file.upload_handler implementation.
   * @param \Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber $guard
   *   Shared upload protection service.
   * @param \Drupal\upload_guard_storage\VerifiedWriter $writer
   *   Publishes the verified snapshot using the configured storage backend.
   *
   * phpcs:disable Generic.CodeAnalysis.UselessOverridingMethod.Found
   */
  public function __construct(
    FileUploadHandlerInterface $inner,
    UploadValidationSubscriber $guard,
    VerifiedWriter $writer,
  ) {
    parent::__construct($inner, $guard, $writer);
  }

  // phpcs:enable

}

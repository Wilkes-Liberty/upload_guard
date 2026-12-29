<?php

/**
 * @file
 * Selects a FileUploadHandlerInterface implementation on Drupal 11.1+.
 *
 * phpcs:disable PSR1.Classes.ClassDeclaration.MultipleClasses
 */

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\file\Upload\FileUploadHandlerInterface;

if (interface_exists(FileUploadHandlerInterface::class)) {
  /**
   * Decorates file.upload_handler for FormFileUploader and JSON:API.
   */
  final class VerifiedUploadHandler extends VerifiedUploadHandlerBase implements FileUploadHandlerInterface {}
}
else {
  /**
   * Decorates file.upload_handler on Drupal 10.3, which has no interface.
   */
  final class VerifiedUploadHandler extends VerifiedUploadHandlerBase {}
}

<?php

declare(strict_types=1);

namespace Drupal\upload_guard_s3fs\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\upload_guard_storage\RemoteStorageInterface;

/**
 * Converts procedural hooks while remaining callable on Drupal 10.3.
 */
final class S3fsHooks {

  /**
   * Constructs the hook implementations.
   */
  public function __construct(private readonly RemoteStorageInterface $remote) {}

  /**
   * Implements hook_s3fs_upload_params_alter().
   */
  #[Hook('s3fs_upload_params_alter')]
  public function s3fsUploadParamsAlter(array &$params): void {
    $this->remote->protect($params);
  }

}

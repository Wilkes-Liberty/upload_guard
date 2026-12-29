<?php

declare(strict_types=1);

namespace Drupal\file_gate_upload_guard\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\KeyValueStore\KeyValueFactoryInterface;
use Drupal\file\FileInterface;

/**
 * Converts procedural hooks while remaining callable on Drupal 10.3.
 */
final class FileGateUploadGuardHooks {

  /**
   * Constructs the hook implementations.
   */
  public function __construct(private readonly KeyValueFactoryInterface $keyValueFactory) {}

  /**
   * Implements hook_ENTITY_TYPE_delete() for files.
   */
  #[Hook('file_delete')]
  public function fileDelete(FileInterface $file): void {
    $this->keyValueFactory->get('file_gate_upload_guard')->delete($file->uuid());
  }

}

<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

/**
 * Publishes inspected files through a trusted, explicitly installed backend.
 */
interface RemoteStorageInterface {

  /**
   * Checks the actual registered wrapper, including remapped local schemes.
   */
  public function supports(string $uri): bool;

  /**
   * Enforces the digest and collision policy in the object write itself.
   *
   * @throws \Drupal\Core\File\Exception\FileWriteException
   *   When the backend cannot confirm a successful protected operation.
   */
  public function publish(string $path, string $digest, string $uri, bool $replace): void;

}

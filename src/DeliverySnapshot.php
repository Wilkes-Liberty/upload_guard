<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

/**
 * Preserves inspected bytes until a download response has been sent.
 */
final class DeliverySnapshot {

  /**
   * Serves the verified bytes even if the original is replaced after checks.
   */
  public static function copy(string $path, string $digest): \SplTempFileObject {
    $copy = new \SplTempFileObject();
    $input = new \SplFileObject($path, 'rb');
    $hash = hash_init('sha256');
    while (!$input->eof()) {
      $chunk = $input->fread(65536);
      if ($chunk === FALSE || ($chunk === '' && !$input->eof()) || $copy->fwrite($chunk) !== strlen($chunk)) {
        throw new \RuntimeException();
      }
      hash_update($hash, $chunk);
    }
    if (!hash_equals($digest, hash_final($hash))) {
      throw new \RuntimeException();
    }
    $copy->rewind();
    return $copy;
  }

}

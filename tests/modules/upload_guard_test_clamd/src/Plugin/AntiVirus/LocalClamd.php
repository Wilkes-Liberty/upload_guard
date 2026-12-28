<?php

declare(strict_types=1);

namespace Drupal\upload_guard_test_clamd\Plugin\AntiVirus;

use Drupal\antivirus_core\Attribute\AntiVirus;
use Drupal\antivirus_core\PluginDefinition\AntiVirusPluginInterface;
use Drupal\antivirus_core\ScanOutcome;
use Drupal\antivirus_core\ScanResult;
use Drupal\antivirus_core\ScanResultInterface;
use Drupal\Core\Plugin\PluginBase;
use Drupal\file\FileInterface;

/**
 * Talks to a real clamd unix socket through the Antivirus 2.x plugin API.
 */
#[AntiVirus(
  id: 'upload_guard_clamd',
  admin_label: 'Local ClamAV daemon',
)]
final class LocalClamd extends PluginBase implements AntiVirusPluginInterface {

  /**
   * {@inheritdoc}
   */
  public function isAvailable(): bool {
    $handler = @fsockopen('unix://' . $this->socket(), 0, $errno, $errstr, 1);
    if (!$handler) {
      return FALSE;
    }
    fwrite($handler, "nPING\n");
    stream_set_timeout($handler, 2);
    $reply = (string) fgets($handler);
    fclose($handler);
    return str_contains($reply, 'PONG');
  }

  /**
   * {@inheritdoc}
   */
  public function scan(FileInterface $file): ScanResultInterface {
    $uri = (string) $file->getFileUri();
    $input = @fopen($uri, 'rb');
    $handler = @fsockopen('unix://' . $this->socket(), 0, $errno, $errstr, 2);
    if (!$input || !$handler) {
      return new ScanResult(ScanOutcome::UNCHECKED);
    }
    try {
      $size = filesize($uri);
      if (!$size) {
        return new ScanResult(ScanOutcome::CLEAN);
      }
      fwrite($handler, "zINSTREAM\0");
      fwrite($handler, pack('N', $size));
      stream_copy_to_stream($input, $handler);
      fwrite($handler, pack('N', 0));
      stream_set_timeout($handler, 10);
      $response = trim((string) fgets($handler));
    }
    finally {
      fclose($input);
      fclose($handler);
    }
    if ($response === 'stream: OK') {
      return new ScanResult(ScanOutcome::CLEAN);
    }
    if (preg_match('/^stream: (.*) FOUND$/', $response, $matches)) {
      return (new ScanResult(ScanOutcome::INFECTED))->setVirusName($matches[1]);
    }
    return new ScanResult(ScanOutcome::UNCHECKED);
  }

  /**
   * Socket path from plugin configuration.
   */
  private function socket(): string {
    $socket = $this->configuration['socket'] ?? '/var/run/clamav/clamd.ctl';
    return is_string($socket) ? $socket : '/var/run/clamav/clamd.ctl';
  }

}

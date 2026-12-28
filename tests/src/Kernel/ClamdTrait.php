<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Config;
use Drupal\clamav\Scanner;
use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\KernelTests\KernelTestBase;

/**
 * Locates a local clamd socket and the EICAR test string.
 */
trait ClamdTrait {

  /**
   * Returns the local unix socket when a daemon is listening.
   */
  protected function clamdSocket(): ?string {
    $socket = getenv('UPLOAD_GUARD_CLAMD_SOCKET') ?: '/var/run/clamav/clamd.ctl';
    return file_exists($socket) ? $socket : NULL;
  }

  /**
   * Skips when no local daemon is present.
   */
  protected function requireClamd(): string {
    $socket = $this->clamdSocket();
    if ($socket === NULL) {
      $this->markTestSkipped('No local clamd unix socket is available.');
    }
    return $socket;
  }

  /**
   * Standard EICAR bytes. Harmless; scanners treat it as a test signature.
   */
  protected function eicarBytes(): string {
    return 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  }

  /**
   * Points the installed ClamAV module at the local daemon without a mock.
   */
  protected function useLiveClamd(int $bytes = 1024): void {
    $socket = $this->requireClamd();
    $this->config('clamav.settings')
      ->set('enabled', TRUE)
      ->set('scan_mode', Config::MODE_UNIX_SOCKET)
      ->set('outage_action', Config::OUTAGE_BLOCK_UNCHECKED)
      ->set('mode_daemon_unixsocket.unixsocket', $socket)
      ->save();
    $values = [
      'maximum_bytes' => $bytes,
      'signature_max_age_hours' => 48,
      'max_concurrent_scans' => 2,
      'maximum_seconds' => 60,
    ];
    if ($this instanceof KernelTestBase) {
      $this->setSetting('upload_guard', $values);
      $this->container->get('kernel')->rebuildContainer();
      $container = $this->container->get('kernel')->getContainer();
      $this->assertInstanceOf(ContainerBuilder::class, $container);
      $this->container = $container;
    }
    else {
      $this->writeSettings([
        'settings' => [
          'upload_guard' => (object) [
            'value' => $values,
            'required' => TRUE,
          ],
        ],
      ]);
      $this->rebuildAll();
    }
    $this->container->set('clamav', new Scanner(new Config()));
    $this->container->set('clamav_config', new Config());
  }

}

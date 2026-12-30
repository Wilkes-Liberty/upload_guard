<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Functional;

use Drupal\Core\Config\FileStorage;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Checks a configuration round trip and removes Upload Guard cleanly.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class ConfigRoundTripTest extends UploadGuardFunctionalTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'file',
    'user',
    'system',
    'clamav',
    'upload_guard',
    'upload_guard_reports',
    'upload_guard_storage',
  ];

  /**
   * Two export/import cycles match and uninstall clears module state.
   */
  public function testExportImportTwiceThenUninstall(): void {
    $this->config('upload_guard.settings')->set('maximum_bytes', 12345)->save();
    $first = $this->exportSync();
    $this->assertSame(12345, $first['upload_guard.settings']['maximum_bytes']);
    $this->container->get('config.manager')->getConfigFactory()->reset();
    $this->importSync($first);
    $this->rebuildAll();
    $second = $this->exportSync();
    $this->assertSame($first, $second);

    $this->assertArrayHasKey('clamav.settings', $second);
    $this->container->get('module_installer')->uninstall(['clamav']);
    $this->assertFalse($this->container->get('module_handler')->moduleExists('clamav'));
    $this->container->get('state')->set('upload_guard.ready', FALSE);
    $this->container->get('module_installer')->uninstall([
      'upload_guard_storage',
      'upload_guard_reports',
      'upload_guard',
    ]);
    $this->rebuildAll();
    $this->assertFalse($this->container->get('module_handler')->moduleExists('upload_guard'));
    $this->assertNull($this->container->get('state')->get('upload_guard.ready'));
    $this->assertFalse($this->container->get('config.storage')->exists('tour.tour.upload_guard_coverage'));
    $this->assertFalse($this->container->get('config.storage')->exists('upload_guard.settings'));
  }

  /**
   * Reads exported active configuration as a name-to-data map.
   */
  private function exportSync(): array {
    $storage = $this->container->get('config.storage');
    $data = [];
    foreach ($storage->listAll() as $name) {
      if (str_starts_with($name, 'upload_guard') || str_starts_with($name, 'clamav.') || $name === 'core.extension') {
        $data[$name] = $storage->read($name);
      }
    }
    ksort($data);
    return $data;
  }

  /**
   * Writes the map back through the sync storage.
   */
  private function importSync(array $data): void {
    $directory = $this->siteDirectory . '/config_export';
    mkdir($directory, 0700, TRUE);
    $sync = new FileStorage($directory);
    foreach ($data as $name => $value) {
      $sync->write($name, $value);
    }
    foreach ($data as $name => $value) {
      $this->config($name)->setData($value)->save();
    }
  }

}

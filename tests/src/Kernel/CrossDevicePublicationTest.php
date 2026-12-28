<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\Core\File\Exception\FileWriteException;
use Drupal\Core\File\FileExists;
use Drupal\file\Upload\InputStreamUploadedFile;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Refuses publication when the scan snapshot is on another filesystem.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class CrossDevicePublicationTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['clamav', 'upload_guard_storage'];

  /**
   * Isolated public and private storage.
   */
  private string $directory;

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    $this->directory = sys_get_temp_dir() . '/cross-device-' . bin2hex(random_bytes(12));
    mkdir($this->directory, 0700);
    mkdir($this->directory . '/public', 0700);
    mkdir($this->directory . '/private', 0700);
    $this->setSetting('file_private_path', $this->directory . '/private');
    $this->setSetting('file_public_path', $this->directory . '/public');
  }

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->container->get('stream_wrapper_manager')->register();
  }

  /**
   * {@inheritdoc}
   */
  protected function tearDown(): void {
    $private = $this->directory . '/private';
    if (is_dir($private) && $this->isMountPoint($private)) {
      exec('sudo -n umount ' . escapeshellarg($private) . ' 2>/dev/null');
    }
    if (isset($this->directory)) {
      $this->container->get('file_system')->deleteRecursive($this->directory);
    }
    parent::tearDown();
  }

  /**
   * HTTP stream publication must not rename across devices.
   */
  public function testHttpUploadCrossDeviceRename(): void {
    $private = $this->directory . '/private';
    exec('sudo -n mount -t tmpfs -o size=16m tmpfs ' . escapeshellarg($private) . ' 2>/dev/null', $output, $code);
    if ($code !== 0 || !$this->isMountPoint($private)) {
      $this->markTestSkipped('Cannot mount tmpfs for a cross-device publication check.');
    }
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $path = $this->directory . '/input';
    file_put_contents($path, 'remote');
    $handler = $this->container->get('file.upload_handler');
    try {
      $handler->handleFileUpload(new InputStreamUploadedFile('cross.txt', 'cross.txt', $path, 6), [], 'private://', FileExists::Replace);
      $this->fail('A cross-device HTTP upload must be refused.');
    }
    catch (FileWriteException $e) {
      $this->assertFileDoesNotExist($private . '/cross.txt');
      $this->assertStringNotContainsString($private, $e->getMessage());
    }

    try {
      $this->container->get('file.repository')->writeData('local', 'private://direct.txt');
      $this->fail('A cross-device write must be refused.');
    }
    catch (FileWriteException $e) {
      $this->assertFileDoesNotExist($private . '/direct.txt');
      $this->assertStringNotContainsString($private, $e->getMessage());
    }
  }

  /**
   * Reports whether the path is a mount point.
   */
  private function isMountPoint(string $path): bool {
    $real = realpath($path);
    $parent = realpath(dirname($path));
    return $real && $parent && (stat($real)['dev'] !== stat($parent)['dev']);
  }

}

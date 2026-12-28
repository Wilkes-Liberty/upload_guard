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
    // Keep the destination on a separate device without mounting as root.
    $root = is_dir('/dev/shm') && is_writable('/dev/shm') ? '/dev/shm' : sys_get_temp_dir();
    $this->directory = $root . '/cross-device-' . bin2hex(random_bytes(12));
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
    if (stat($private)['dev'] === stat(sys_get_temp_dir())['dev']) {
      $this->markTestSkipped('A second writable filesystem is required for cross-device publication.');
    }
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $path = $this->directory . '/input';
    file_put_contents($path, 'remote');
    $handler = $this->container->get('file.upload_handler');
    // Drupal 10 needs the legacy flag for streams without form validation.
    $legacy = version_compare(\Drupal::VERSION, '11.0.0', '<') ? [FALSE] : [];
    try {
      $handler->handleFileUpload(new InputStreamUploadedFile('cross.txt', 'cross.txt', $path, 6), [], 'private://', FileExists::Replace, ...$legacy);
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

}

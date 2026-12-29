<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\Core\File\FileExists;
use Drupal\file\Upload\FileUploadHandlerInterface;
use Drupal\file\Upload\InputStreamUploadedFile;
use Drupal\upload_guard_storage\VerifiedUploadHandler;
use Drupal\upload_guard_test_handler\SecureFileUploadHandler;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Decorates a final file.upload_handler replacement and verifies writes.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class FinalHandlerDecoratorTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'clamav',
    'upload_guard_test_handler',
    'upload_guard_storage',
  ];

  /**
   * Isolated private storage on one filesystem.
   */
  private string $directory;

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    $this->directory = sys_get_temp_dir() . '/final-handler-' . bin2hex(random_bytes(12));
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
   * The decorator wraps the final inner handler and publishes scanned bytes.
   */
  public function testDecoratorWrapsFinalHandlerAndVerifies(): void {
    // Mock the scanner before resolving services that inject ScannerPool.
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_INFECTED,
    );
    $handler = $this->container->get('file.upload_handler');
    $this->assertInstanceOf(VerifiedUploadHandler::class, $handler);
    if (interface_exists(FileUploadHandlerInterface::class)) {
      $this->assertInstanceOf(FileUploadHandlerInterface::class, $handler);
    }
    $inner = (new \ReflectionProperty($handler, 'inner'))->getValue($handler);
    $this->assertInstanceOf(SecureFileUploadHandler::class, $inner);
    $legacy = version_compare(\Drupal::VERSION, '11.0.0', '<') ? [FALSE] : [];
    $path = $this->directory . '/private/input';
    file_put_contents($path, 'clean');
    $ok = $handler->handleFileUpload(new InputStreamUploadedFile('api.txt', 'api.txt', $path, 5), [], 'private://', FileExists::Replace, ...$legacy);
    $this->assertFalse($ok->hasViolations());
    $this->assertSame('clean', file_get_contents('private://api.txt'));

    file_put_contents($path, 'virus');
    $denied = $handler->handleFileUpload(new InputStreamUploadedFile('api.txt', 'api.txt', $path, 5), [], 'private://', FileExists::Replace, ...$legacy);
    $this->assertTrue($denied->hasViolations());
    $this->assertSame('clean', file_get_contents('private://api.txt'));
  }

}

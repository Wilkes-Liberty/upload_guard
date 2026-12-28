<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\Core\File\FileExists;
use Drupal\file\Entity\File;
use Drupal\file\Upload\InputStreamUploadedFile;
use Drupal\upload_guard\Status;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Scans clean bytes and EICAR through a real local clamd socket.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class LiveClamavDaemonTest extends GuardTestBase {

  use ClamdTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['clamav', 'upload_guard_storage'];

  /**
   * Isolated public and private storage on one filesystem.
   */
  private string $directory;

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    $this->directory = sys_get_temp_dir() . '/live-' . bin2hex(random_bytes(12));
    mkdir($this->directory, 0700);
    mkdir($this->directory . '/public', 0700);
    mkdir($this->directory . '/private', 0700);
    $this->setSetting('file_public_path', $this->directory . '/public');
    $this->setSetting('file_private_path', $this->directory . '/private');
  }

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->useLiveClamd();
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
   * Clean text is accepted; EICAR is refused without leaking the path.
   */
  public function testDaemonCleanAndEicar(): void {
    $policy = $this->container->get('upload_guard.policy');
    $this->assertTrue($policy->ready());
    $this->assertSame(['clamav' => 'ready'], $this->container->get(Status::class)->report()['scanner_checks']);

    $clean = 'temporary://clean.txt';
    file_put_contents($clean, 'harmless sample');
    $this->assertNull($policy->inspect(File::create(['uri' => $clean])));

    $eicar = 'temporary://eicar.com';
    file_put_contents($eicar, $this->eicarBytes());
    $message = $policy->inspect(File::create(['uri' => $eicar]));
    $this->assertNotNull($message);
    $this->assertStringContainsString('did not pass the security check', $message);
    $this->assertStringNotContainsString($eicar, $message);
    $this->assertStringNotContainsString('Eicar', $message);
  }

  /**
   * JSON:API and REST share the stream handler against the live daemon.
   */
  public function testJsonApiStream(): void {
    $handler = $this->container->get('file.upload_handler');
    // Drupal 10 needs the legacy flag for streams without form validation.
    $legacy = version_compare(\Drupal::VERSION, '11.0.0', '<') ? [FALSE] : [];
    $path = $this->directory . '/private/input';
    file_put_contents($path, 'stream-ok');
    $ok = $handler->handleFileUpload(new InputStreamUploadedFile('api.txt', 'api.txt', $path, 9), [], 'private://', FileExists::Replace, ...$legacy);
    $this->assertFalse($ok->hasViolations());
    $this->assertSame('stream-ok', file_get_contents('private://api.txt'));

    file_put_contents($path, $this->eicarBytes());
    $denied = $handler->handleFileUpload(new InputStreamUploadedFile('api.txt', 'api.txt', $path, strlen($this->eicarBytes())), [], 'private://', FileExists::Replace, ...$legacy);
    $this->assertTrue($denied->hasViolations());
    $this->assertSame('stream-ok', file_get_contents('private://api.txt'));
    $this->assertStringNotContainsString($path, (string) $denied->getViolations()[0]->getMessage());
  }

}

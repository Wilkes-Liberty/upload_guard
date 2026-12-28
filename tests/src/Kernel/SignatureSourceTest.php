<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\upload_guard\Status;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Uses a local CVD header when the daemon VERSION command is disabled.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class SignatureSourceTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['clamav'];

  /**
   * Temporary CVD directory.
   */
  private string $directory;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->directory = sys_get_temp_dir() . '/cvd-' . bin2hex(random_bytes(8));
    mkdir($this->directory, 0700);
  }

  /**
   * {@inheritdoc}
   */
  protected function tearDown(): void {
    if (isset($this->directory) && is_dir($this->directory)) {
      $this->container->get('file_system')->deleteRecursive($this->directory);
    }
    parent::tearDown();
  }

  /**
   * COMMAND UNAVAILABLE is not ready unless a configured CVD is current.
   */
  public function testCvdFallbackAndRefusal(): void {
    $scanner = $this->createMock(Scanner::class);
    $scanner->method('isEnabled')->willReturn(TRUE);
    $scanner->method('allowUncheckedFiles')->willReturn(FALSE);
    $scanner->method('version')->willReturn("COMMAND UNAVAILABLE\n");
    $this->container->set('clamav', $scanner);
    $reader = $this->container->get(Status::class);
    $this->assertSame(['clamav' => 'invalid_signature_date'], $reader->report()['scanner_checks']);

    $header = 'ClamAV-VDB:' . gmdate('j M Y H-i') . " +0000:28224:1:90:abc:sig:builder:1\n";
    file_put_contents($this->directory . '/daily.cvd', $header . str_repeat('x', 64));
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'signature_max_age_hours' => 48,
      'clamav_database_directory' => $this->directory,
    ]);
    $this->assertSame(['clamav' => 'ready'], $reader->report()['scanner_checks']);

    $old = 'ClamAV-VDB:1 Jan 2020 00-00 +0000:1:1:90:abc:sig:builder:1\n';
    file_put_contents($this->directory . '/daily.cvd', $old);
    $this->assertSame(['clamav' => 'stale_signatures'], $reader->report()['scanner_checks']);
  }

}

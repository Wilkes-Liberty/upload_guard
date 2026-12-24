<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\KernelTests\KernelTestBase;

/**
 * Provides the upload validation fixture.
 */
abstract class GuardTestBase extends KernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system', 'user', 'field', 'file', 'upload_guard'];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installEntitySchema('user');
    $this->installEntitySchema('file');
    $this->installSchema('file', ['file_usage']);
    $this->installConfig(['field', 'file']);
    if ($this->container->get('module_handler')->moduleExists('clamav')) {
      $this->installConfig(['clamav']);
    }
    $this->setSetting('upload_guard', ['maximum_bytes' => 32]);
  }

  /**
   * Substitutes only the daemon-facing scanner.
   *
   * @return \Drupal\clamav\Scanner&\PHPUnit\Framework\MockObject\MockObject
   *   Scanner test double.
   */
  protected function scanner(int $age = 0): Scanner {
    $scanner = $this->createMock(Scanner::class);
    $scanner->method('isEnabled')->willReturn(TRUE);
    $scanner->method('allowUncheckedFiles')->willReturn(FALSE);
    $scanner->method('version')->willReturn('ClamAV 1.4/123/' . gmdate('D M j H:i:s Y', time() - $age));
    $this->container->set('clamav', $scanner);
    return $scanner;
  }

}

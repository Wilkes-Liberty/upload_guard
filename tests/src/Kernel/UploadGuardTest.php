<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\file\Entity\File;
use Drupal\file\FileInterface;
use Drupal\file\Validation\FileValidationEvent;
use Drupal\upload_guard\Status;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\Validator\ConstraintViolationList;

/**
 * Tests the actual Drupal validation subscriber with a controlled scanner.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class UploadGuardTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['clamav'];

  /**
   * Tests listener drift and the exact public status schema.
   */
  public function testStatus(): void {
    $this->scanner()->expects($this->never())->method('scan');
    $reader = $this->container->get(Status::class);
    $initial = $reader->report();
    $this->assertSame([
      'ready' => TRUE,
      'scanner_ready' => TRUE,
      'scanner_checks' => ['clamav' => 'ready'],
      'scan_scope' => 'all',
      'verified_storage' => FALSE,
      's3fs_enabled' => FALSE,
      'validation_ready' => TRUE,
      'file_gate_enabled' => FALSE,
      'maximum_bytes' => 32,
      'signature_max_age_hours' => 48,
      'max_concurrent_scans' => 2,
      'maximum_seconds' => 60,
    ], $initial);
    $subscriber = $this->container->get('clamav.file_validation_subscriber');
    $this->container->get('event_dispatcher')->removeListener(FileValidationEvent::class, [$subscriber, 'validate']);
    $this->assertFalse($reader->report()['ready']);
    $this->assertFalse($reader->report()['validation_ready']);
  }

  /**
   * Enforces saved values without falling back past a broken override.
   */
  public function testSavedLimits(): void {
    $this->installConfig(['upload_guard']);
    $this->setSetting('upload_guard', []);
    $this->scanner()->expects($this->once())->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $policy = $this->container->get('upload_guard.policy');
    $path = 'temporary://sample.txt';
    file_put_contents($path, 'sample');
    $file = File::create(['uri' => $path]);
    $this->assertFalse($policy->ready());
    $this->assertNotNull($policy->inspect($file));
    $config = $this->config('upload_guard.settings');
    $config->set('maximum_bytes', 5)->set('maximum_seconds', 16)->save();
    $this->assertTrue($policy->ready());
    $this->assertNotNull($policy->inspect($file));
    $config->set('maximum_bytes', 6)->save();
    $this->assertNull($policy->inspect($file));
    foreach ([0, NULL, '8MB', 1073741825] as $invalid) {
      $this->setSetting('upload_guard', ['maximum_bytes' => $invalid]);
      $this->assertTrue($policy->isLocked('maximum_bytes'));
      $this->assertSame(16, $policy->limits()['@seconds']);
      $this->assertFalse($policy->ready());
      $this->assertNotNull($policy->inspect($file));
    }
    $this->setSetting('upload_guard', ['scanners' => []]);
    $this->assertFalse($policy->ready());
    $this->assertNotNull($policy->inspect($file));
  }

  /**
   * Verifies one scan per new validation and no duplicate ClamAV subscriber.
   */
  public function testValidation(): void {
    $path = 'temporary://sample.txt';
    file_put_contents($path, 'sample');
    $file = File::create(['uri' => $path, 'filesize' => 999]);
    $verdicts = [Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_INFECTED, Scanner::FILE_IS_UNCHECKED];
    $scanner = $this->scanner();
    $scanner->expects($this->exactly(3))->method('scan')->willReturnCallback(function (FileInterface $copy) use (&$verdicts, $path): int {
      $this->assertNotSame($path, $copy->getFileUri());
      $this->assertSame('sample', file_get_contents($copy->getFileUri()));
      $this->assertEquals(6, $copy->getSize());
      return array_shift($verdicts);
    });
    $dispatcher = $this->container->get('event_dispatcher');
    foreach ([0, 1, 1] as $expected) {
      $event = new FileValidationEvent($file, new ConstraintViolationList());
      $dispatcher->dispatch($event);
      $this->assertCount($expected, $event->violations);
    }
    // An existing violation must not trigger a second scan.
    $dispatcher->dispatch($event);
    $this->assertCount(1, $event->violations);
    $file->save();
    $event = new FileValidationEvent($file, new ConstraintViolationList());
    $dispatcher->dispatch($event);
    $this->assertCount(0, $event->violations);
  }

  /**
   * Rejects replacements, oversized inputs and untrusted schemes.
   */
  public function testIntegrity(): void {
    $path = 'temporary://sample.txt';
    $file = File::create(['uri' => $path]);
    $snapshot = NULL;
    $scanner = $this->scanner();
    $scanner->expects($this->once())->method('scan')->willReturnCallback(function (FileInterface $copy) use ($path, &$snapshot): int {
      $snapshot = $copy->getFileUri();
      file_put_contents($path, 'after');
      return Scanner::FILE_IS_CLEAN;
    });
    $policy = $this->container->get('upload_guard.policy');
    foreach (['', str_repeat('a', 33), 'prior'] as $bytes) {
      file_put_contents($path, $bytes);
      $this->assertNotNull($policy->inspect($file));
    }
    $this->assertNotNull($snapshot);
    $this->assertFileDoesNotExist($snapshot);
    $file->setFileUri('https://example.org/sample.txt');
    $this->assertNotNull($policy->inspect($file));
  }

  /**
   * Checks that a late response fails and releases the only scan slot.
   */
  public function testLateResult(): void {
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'max_concurrent_scans' => 1,
      'maximum_seconds' => 1,
    ]);
    $path = 'temporary://file.txt';
    file_put_contents($path, 'sample');
    $file = File::create(['uri' => $path]);
    $slow = TRUE;
    $this->scanner()->method('scan')->willReturnCallback(static function () use (&$slow): int {
      if ($slow) {
        usleep(1100000);
        $slow = FALSE;
      }
      return Scanner::FILE_IS_CLEAN;
    });
    $policy = $this->container->get('upload_guard.policy');
    $this->assertNotNull($policy->inspect($file));
    $this->assertNull($policy->inspect($file));
  }

  /**
   * A second antivirus file constraint must not look like a single scan path.
   */
  public function testConflictingValidators(): void {
    $this->scanner()->expects($this->never())->method('scan');
    $reader = $this->container->get(Status::class);
    $type = $this->container->get('entity_type.manager')->getDefinition('file');
    $type->addConstraint('FileIsClean');
    $report = $reader->report();
    $this->assertTrue($report['scanner_ready']);
    $this->assertFalse($report['validation_ready']);
    $this->assertFalse($report['ready']);
  }

  /**
   * Rejects inconsistent timestamps even when PHP normalizes them to today.
   */
  public function testSignatureDates(): void {
    $now = time();
    $scanner = $this->createMock(Scanner::class);
    $scanner->method('isEnabled')->willReturn(TRUE);
    $scanner->method('allowUncheckedFiles')->willReturn(FALSE);
    $prefix = 'ClamAV 1.4/123/';
    $scanner->method('version')->willReturn(
      $prefix . gmdate('D', $now) . gmdate(' M j H:i:s Y', $now - 86400),
      $prefix . gmdate('D M j H:i:s Y', $now + 3600),
      $prefix . gmdate('D M d H:i:s Y', $now),
      $prefix . gmdate('D M  j H:i:s Y', $now),
    );
    $this->container->set('clamav', $scanner);
    $policy = $this->container->get('upload_guard.policy');
    $this->assertFalse($policy->ready());
    $this->assertFalse($policy->ready());
    $this->assertTrue($policy->ready());
    $this->assertTrue($policy->ready());
  }

  /**
   * Blocks old signatures and a missing byte ceiling.
   */
  public function testUnavailable(): void {
    $this->scanner(49 * 3600);
    $policy = $this->container->get('upload_guard.policy');
    $this->assertFalse($policy->ready());
    $this->setSetting('upload_guard', ['maximum_bytes' => 128, 'signature_max_age_hours' => 72]);
    $this->assertTrue($policy->ready());
    $this->setSetting('upload_guard', []);
    $this->assertFalse($policy->ready());
  }

  /**
   * A disabled scanner refuses uploads without invoking a scan.
   */
  public function testDisabledScanner(): void {
    $path = 'temporary://sample.txt';
    file_put_contents($path, 'sample');
    $scanner = $this->createMock(Scanner::class);
    $scanner->method('isEnabled')->willReturn(FALSE);
    $scanner->method('allowUncheckedFiles')->willReturn(FALSE);
    $scanner->expects($this->never())->method('scan');
    $this->container->set('clamav', $scanner);
    $policy = $this->container->get('upload_guard.policy');
    $this->assertFalse($policy->ready());
    $this->assertSame(['clamav' => 'disabled'], $policy->health());
    $message = $policy->inspect(File::create(['uri' => $path]));
    $this->assertSame('File uploads are temporarily unavailable. Try again later.', $message);
  }

  /**
   * A scanner exception is an outage, not a clean result.
   */
  public function testUnreachableScanner(): void {
    $path = 'temporary://sample.txt';
    file_put_contents($path, 'sample');
    $scanner = $this->createMock(Scanner::class);
    $scanner->method('isEnabled')->willThrowException(new \RuntimeException('socket'));
    $scanner->expects($this->never())->method('scan');
    $this->container->set('clamav', $scanner);
    $policy = $this->container->get('upload_guard.policy');
    $this->assertSame(['clamav' => 'unavailable'], $policy->health());
    $message = $policy->inspect(File::create(['uri' => $path]));
    $this->assertSame('File uploads are temporarily unavailable. Try again later.', $message);
    $this->assertStringNotContainsString('socket', $message);
  }

  /**
   * An interrupted scan and an unchecked result stay refused.
   */
  public function testIncompleteScanNeverClean(): void {
    $path = 'temporary://sample.txt';
    file_put_contents($path, 'sample');
    $file = File::create(['uri' => $path]);
    $calls = 0;
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturnCallback(
      static function () use (&$calls): int {
        $calls++;
        if ($calls === 1) {
          throw new \RuntimeException('daemon reset');
        }
        return Scanner::FILE_IS_UNCHECKED;
      },
    );
    $policy = $this->container->get('upload_guard.policy');
    $first = $policy->inspect($file);
    $second = $policy->inspect($file);
    $this->assertSame('The file could not be inspected. Try again later.', $first);
    $this->assertSame('The security scanner is temporarily unavailable, please try again later.', $second);
    $this->assertStringNotContainsString('did not pass the security check', $first . $second);
    $this->assertStringNotContainsString('daemon reset', $first);
    $this->assertStringNotContainsString($path, $first . $second);
  }

  /**
   * An unreachable scanner refuses the upload with a distinct user message.
   */
  public function testScannerDownMessage(): void {
    $path = 'temporary://sample.txt';
    file_put_contents($path, 'sample');
    $file = File::create(['uri' => $path]);
    $this->scanner()->expects($this->once())->method('scan')->willReturn(Scanner::FILE_IS_UNCHECKED);
    $violations = $this->container->get('file.validator')->validate($file, []);
    $this->assertCount(1, $violations);
    $this->assertSame('The security scanner is temporarily unavailable, please try again later.', (string) $violations[0]->getMessage());
    $this->assertStringNotContainsString('did not pass the security check', (string) $violations[0]->getMessage());
  }

  /**
   * An infected file still uses the security-check message, not an outage.
   */
  public function testInfectedUsesSecurityCheckMessage(): void {
    $path = 'temporary://sample.txt';
    file_put_contents($path, 'sample');
    $this->scanner()->expects($this->once())->method('scan')->willReturn(Scanner::FILE_IS_INFECTED);
    $message = $this->container->get('upload_guard.policy')->inspect(File::create(['uri' => $path]));
    $this->assertStringContainsString('did not pass the security check', (string) $message);
    $this->assertStringNotContainsString('temporarily unavailable', (string) $message);
  }

  /**
   * Occupied scan slots refuse additional work without scanning.
   */
  public function testBusySlot(): void {
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'max_concurrent_scans' => 1,
    ]);
    $path = 'temporary://busy.txt';
    file_put_contents($path, 'sample');
    $file = File::create(['uri' => $path]);
    $this->scanner()->expects($this->never())->method('scan');
    $lock = $this->createMock(LockBackendInterface::class);
    $lock->method('acquire')->willReturn(FALSE);
    $this->container->set('lock', $lock);
    $message = $this->container->get('upload_guard.policy')->inspect($file);
    $this->assertSame('File uploads are busy. Try again in a moment.', $message);
  }

  /**
   * Identical bytes and renamed replacements each require a fresh scan.
   */
  public function testVerdictsFollowContent(): void {
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'signature_max_age_hours' => 48,
    ]);
    $scanner = $this->scanner(2 * 3600);
    $scanner->expects($this->exactly(3))->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $policy = $this->container->get('upload_guard.policy');
    foreach (['temporary://one.txt', 'temporary://two.txt'] as $uri) {
      file_put_contents($uri, 'same');
      $this->assertNull($policy->inspect(File::create(['uri' => $uri])));
    }
    file_put_contents('temporary://one.txt', 'other');
    $this->assertNull($policy->inspect(File::create(['uri' => 'temporary://one.txt'])));
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'signature_max_age_hours' => 1,
    ]);
    $this->assertNotNull($policy->inspect(File::create(['uri' => 'temporary://one.txt'])));
  }

  /**
   * Verifies that cron records outages and recovery without scanning files.
   */
  public function testHealthTransitions(): void {
    $this->scanner(49 * 3600)->expects($this->never())->method('scan');
    $state = $this->container->get('state');
    upload_guard_cron();
    $this->assertFalse($state->get('upload_guard.ready'));
    $this->assertSame(['clamav' => 'stale_signatures'], $this->container->get(Status::class)->report()['scanner_checks']);
    $this->setSetting('upload_guard', ['maximum_bytes' => 32, 'signature_max_age_hours' => 72]);
    upload_guard_cron();
    $this->assertTrue($state->get('upload_guard.ready'));
  }

}

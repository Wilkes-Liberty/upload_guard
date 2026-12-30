<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\file\Entity\File;
use Drupal\file\FileInterface;
use Drupal\file\Validation\FileValidationEvent;
use Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber;
use Drupal\upload_guard\Status;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\Validator\ConstraintViolation;
use Symfony\Component\Validator\ConstraintViolationList;

/**
 * Checks automatic validation and explicit inspection against the same file.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class ScanScopeTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['clamav'];

  /**
   * New, legacy and unrecognized settings keep automatic validation active.
   */
  public function testDefaultAndLegacyScope(): void {
    $this->installConfig(['upload_guard']);
    $this->assertSame('all', $this->config('upload_guard.settings')->get('scan_scope'));
    $this->scanner()->expects($this->exactly(3))->method('scan')->willReturn(Scanner::FILE_IS_UNCHECKED);
    $file = $this->sample();
    $this->assertRejected($file);

    // Reproduce a pre-upgrade record and malformed stored data without
    // passing them through the current settings form or schema validation.
    $storage = $this->container->get('config.storage');
    $config = $storage->read('upload_guard.settings');
    unset($config['scan_scope']);
    foreach ([$config, $config + ['scan_scope' => 'unknown']] as $record) {
      $storage->write('upload_guard.settings', $record);
      $this->container->get('config.factory')->reset('upload_guard.settings');
      $this->assertRejected($file);
    }
  }

  /**
   * Applications still have to obtain a clean verdict for explicit requests.
   */
  public function testIntegrationsOnly(): void {
    $this->installConfig(['upload_guard']);
    $this->config('upload_guard.settings')->set('scan_scope', 'integrations')->save();
    $this->scanner()->expects($this->exactly(3))->method('scan')->willReturn(
      Scanner::FILE_IS_UNCHECKED,
      Scanner::FILE_IS_INFECTED,
      Scanner::FILE_IS_CLEAN,
    );
    $file = $this->sample();
    $policy = $this->container->get('upload_guard.policy');
    $this->assertSame('integrations', $policy->scanScope());
    $this->assertSame('integrations', $this->container->get(Status::class)->coverage()['scan_scope']);
    $this->assertCount(0, $this->validateFile($file)->violations);
    /** @var \ArrayObject<int, array{string|false, string}> $received */
    $received = new \ArrayObject();
    $receive = static function (string $path, string $digest) use ($received): void {
      $received[] = [file_get_contents($path), $digest];
    };
    $this->assertNotNull($policy->inspect($file, $receive));
    $result = $policy->examine($file, $receive);
    $this->assertSame('rejected', $result['verdict']);
    $this->assertNotNull($result['message']);
    $this->assertSame([], $received->getArrayCopy());
    $this->assertNull($policy->inspect($file, $receive));
    $this->assertSame([['sample', hash('sha256', 'sample')]], $received->getArrayCopy());
  }

  /**
   * A server override takes precedence, including a malformed override.
   */
  public function testSettingsOverride(): void {
    $this->installConfig(['upload_guard']);
    $this->scanner()->expects($this->exactly(3))->method('scan')->willReturn(Scanner::FILE_IS_INFECTED);
    $file = $this->sample();
    $this->setSetting('upload_guard', ['maximum_bytes' => 32, 'scan_scope' => 'integrations']);
    $this->assertTrue($this->container->get('upload_guard.policy')->isLocked('scan_scope'));
    $this->assertCount(0, $this->validateFile($file)->violations);

    $this->config('upload_guard.settings')->set('scan_scope', 'integrations')->save();
    foreach (['all', 'unknown', NULL] as $override) {
      $this->setSetting('upload_guard', ['maximum_bytes' => 32, 'scan_scope' => $override]);
      $this->assertRejected($file);
    }
  }

  /**
   * The verified storage handoff scans only the matching file in its call.
   */
  public function testVerifiedStorageReceiver(): void {
    $this->installConfig(['upload_guard']);
    $this->config('upload_guard.settings')->set('scan_scope', 'integrations')->save();
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturn(
      Scanner::FILE_IS_UNCHECKED,
      Scanner::FILE_IS_CLEAN,
    );
    $file = $this->sample();
    $other = $this->sample('other.txt');
    $guard = $this->container->get(UploadValidationSubscriber::class);
    /** @var \ArrayObject<int, string|false> $received */
    $received = new \ArrayObject();
    $guard->duringUpload(
      $file->getFileUri(),
      static function (string $path) use ($received): void {
        $received[] = file_get_contents($path);
      },
      function () use ($file, $other, $received): void {
        $this->assertCount(0, $this->validateFile($other)->violations);
        $this->assertCount(1, $this->validateFile($file)->violations);
        $this->assertSame([], $received->getArrayCopy());
        $this->assertCount(0, $this->validateFile($file)->violations);
      },
    );
    $this->assertSame(['sample'], $received->getArrayCopy());
    $this->assertCount(0, $this->validateFile($file)->violations);
  }

  /**
   * Earlier errors are preserved in both modes without another scan.
   */
  public function testPriorViolations(): void {
    $this->installConfig(['upload_guard']);
    $this->scanner()->expects($this->never())->method('scan');
    $file = $this->sample();
    $prior = new ConstraintViolation('Invalid file.', 'Invalid file.', [], $file, '', NULL);
    foreach (['all', 'integrations'] as $scope) {
      $this->config('upload_guard.settings')->set('scan_scope', $scope)->save();
      $event = $this->validateFile($file, new ConstraintViolationList([$prior]));
      $this->assertCount(1, $event->violations);
      $this->assertSame($prior, $event->violations->get(0));
    }
  }

  /**
   * Creates a new local upload with no permanent file record.
   */
  private function sample(string $name = 'sample.txt'): FileInterface {
    $path = 'temporary://' . $name;
    file_put_contents($path, 'sample');
    return File::create(['uri' => $path]);
  }

  /**
   * Dispatches through the subscriber installed by the module.
   */
  private function validateFile(FileInterface $file, ?ConstraintViolationList $violations = NULL): FileValidationEvent {
    $event = new FileValidationEvent($file, $violations ?? new ConstraintViolationList());
    $this->container->get('event_dispatcher')->dispatch($event);
    return $event;
  }

  /**
   * Asserts that the reported policy agrees with the automatic decision.
   */
  private function assertRejected(FileInterface $file): void {
    $this->assertSame('all', $this->container->get('upload_guard.policy')->scanScope());
    $this->assertSame('all', $this->container->get(Status::class)->coverage()['scan_scope']);
    $event = $this->validateFile($file);
    $this->assertCount(1, $event->violations);
    $this->assertSame('upload_guard.rejected', $event->violations->get(0)->getCode());
  }

}

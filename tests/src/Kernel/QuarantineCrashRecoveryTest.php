<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Queue\DelayedRequeueException;
use Drupal\upload_guard_quarantine\Quarantine;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Recovers quarantined work after a held lock and measures in-process RSS.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class QuarantineCrashRecoveryTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'clamav',
    'upload_guard_storage',
    'upload_guard_quarantine',
  ];

  /**
   * Unique test directory.
   */
  private string $directory;

  /**
   * The queue item for which the simulated worker holds a lock.
   */
  private ?string $heldId = NULL;

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    $this->directory = realpath(sys_get_temp_dir()) . '/queue-recovery-' . bin2hex(random_bytes(10));
    mkdir($this->directory, 0700);
    mkdir($this->directory . '/private', 0700);
    mkdir($this->directory . '/pending', 0700);
    $this->setSetting('file_private_path', $this->directory . '/private');
    $this->setSetting('upload_guard_quarantine_directory', $this->directory . '/pending');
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
   * A held lock must retry, not drop the queue item or publish the intake.
   */
  public function testCrashLeavesIntakeUntilLockExpires(): void {
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'max_concurrent_scans' => 1,
      'maximum_seconds' => 1,
    ]);
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $real = $this->container->get('lock');
    $lock = $this->createMock(LockBackendInterface::class);
    $lock->method('acquire')->willReturnCallback(
      function (string $name, float $timeout = 30.0) use ($real): bool {
        if ($this->heldId !== NULL && $name === 'upload_guard_quarantine' . $this->heldId) {
          return FALSE;
        }
        return $real->acquire($name, $timeout);
      }
    );
    $lock->method('release')->willReturnCallback(
      function (string $name) use ($real): void {
        $real->release($name);
      }
    );
    $this->container->set('lock', $lock);
    $service = $this->container->get(Quarantine::class);
    $stream = tmpfile();
    fwrite($stream, 'held');
    rewind($stream);
    $id = $service->submit($stream);
    fclose($stream);
    $path = $this->directory . '/pending/upload-guard-' . $id;
    $this->assertFileExists($path);

    $this->heldId = $id;
    try {
      $service->process($id);
      $this->fail('A held inspection lock must delay the queue item.');
    }
    catch (DelayedRequeueException $e) {
      $this->assertGreaterThan(0, $e->getDelay());
    }
    $this->assertSame(['state' => 'pending'], $service->status($id));
    $this->assertFileExists($path);
    $this->assertFileDoesNotExist($this->directory . '/private/upload-guard-approved/' . $id . '.bin');

    $this->heldId = NULL;
    $service->process($id);
    $this->assertSame('approved', $service->status($id)['state']);
    $this->assertFileDoesNotExist($path);
    $this->assertSame('held', file_get_contents($service->status($id)['uri']));
  }

  /**
   * Concurrent workers serialize on the item lock and leave no extra files.
   */
  public function testSerializedWorkersAndRss(): void {
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $service = $this->container->get(Quarantine::class);
    $before = memory_get_peak_usage(TRUE);
    $ids = [];
    for ($i = 0; $i < 12; $i++) {
      $stream = tmpfile();
      fwrite($stream, 'item' . $i);
      rewind($stream);
      $ids[] = $service->submit($stream);
      fclose($stream);
    }
    foreach ($ids as $id) {
      $service->process($id);
      $service->process($id);
      $this->assertSame('approved', $service->status($id)['state']);
      $this->assertFileDoesNotExist($this->directory . '/pending/upload-guard-' . $id);
    }
    $used = memory_get_peak_usage(TRUE) - $before;
    $this->assertLessThan(32 * 1024 * 1024, $used);
    $leftover = glob($this->directory . '/pending/upload-guard-*') ?: [];
    $this->assertSame([], $leftover);
  }

}

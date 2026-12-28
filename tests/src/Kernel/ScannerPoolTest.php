<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\antivirus_core\Collection\ScannersList;
use Drupal\antivirus_core\Entity\AntiVirusScannerInterface;
use Drupal\antivirus_core\PluginDefinition\AntiVirusPluginInterface;
use Drupal\antivirus_core\ScanOutcome;
use Drupal\antivirus_core\ScanResult;
use Drupal\file\Entity\File;
use Drupal\upload_guard\Status;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Exercises the optional registry without ClamAV or a second subscriber.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class ScannerPoolTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['antivirus_core'];

  /**
   * Requires two distinct clean verdicts and rejects unknown configurations.
   */
  public function testProviders(): void {
    $plugin = $this->createMock(AntiVirusPluginInterface::class);
    $plugin->method('isAvailable')->willReturn(TRUE);
    $entities = [];
    foreach (['one', 'two'] as $id) {
      $entity = $this->createMock(AntiVirusScannerInterface::class);
      $entity->method('id')->willReturn($id);
      $entity->method('status')->willReturn(TRUE);
      $entity->method('scanner')->willReturn($plugin);
      $entities[$id] = $entity;
    }
    $entities['one']->expects($this->exactly(4))->method('scan')->willReturn(new ScanResult(ScanOutcome::CLEAN));
    $entities['two']->expects($this->exactly(4))->method('scan')->willReturn(
      new ScanResult(ScanOutcome::CLEAN),
      new ScanResult(ScanOutcome::UNKNOWN),
      new ScanResult(ScanOutcome::UNCHECKED),
      new ScanResult(ScanOutcome::INFECTED),
    );
    $this->container->set('antivirus_core.scanners', new ScannersList($entities));
    $reader = $this->container->get(Status::class);
    $this->assertSame(['clamav' => 'missing'], $reader->report()['scanner_checks']);
    $this->setSetting('upload_guard', ['maximum_bytes' => 32, 'scanners' => []]);
    $this->assertSame(['configuration' => 'invalid_selection'], $reader->report()['scanner_checks']);
    foreach ([['antivirus:missing'], ['antivirus:one', 'antivirus:one'], ['unknown']] as $ids) {
      $this->setSetting('upload_guard', ['maximum_bytes' => 32, 'scanners' => $ids]);
      $this->assertFalse($reader->report()['ready']);
    }
    $this->setSetting('upload_guard', ['maximum_bytes' => 32, 'scanners' => ['antivirus:one', 'antivirus:two']]);
    $this->assertTrue($reader->report()['ready']);
    $uri = 'temporary://check.txt';
    file_put_contents($uri, 'test');
    $file = File::create(['uri' => $uri]);
    foreach ([0, 1, 1, 1] as $expected) {
      $this->assertCount($expected, $this->container->get('file.validator')->validate($file, []));
    }
  }

  /**
   * A disabled or throwing registry scanner fails closed.
   */
  public function testDisabledAndThrowingProviders(): void {
    $plugin = $this->createMock(AntiVirusPluginInterface::class);
    $plugin->method('isAvailable')->willReturn(FALSE);
    $disabled = $this->createMock(AntiVirusScannerInterface::class);
    $disabled->method('id')->willReturn('paused');
    $disabled->method('status')->willReturn(FALSE);
    $disabled->method('scanner')->willReturn($plugin);
    $disabled->expects($this->never())->method('scan');
    $throwing = $this->createMock(AntiVirusScannerInterface::class);
    $throwing->method('id')->willReturn('faulty');
    $throwing->method('status')->willReturn(TRUE);
    $throwing->method('scanner')->willThrowException(new \RuntimeException('provider'));
    $throwing->expects($this->never())->method('scan');
    $this->container->set('antivirus_core.scanners', new ScannersList([
      'paused' => $disabled,
      'faulty' => $throwing,
    ]));
    $reader = $this->container->get(Status::class);
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'scanners' => ['antivirus:paused'],
    ]);
    $this->assertSame(['antivirus:paused' => 'disabled'], $reader->report()['scanner_checks']);
    $this->assertFalse($reader->report()['ready']);
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'scanners' => ['antivirus:faulty'],
    ]);
    $this->assertSame(['antivirus:faulty' => 'unavailable'], $reader->report()['scanner_checks']);
    $uri = 'temporary://check.txt';
    file_put_contents($uri, 'test');
    $this->assertCount(1, $this->container->get('file.validator')->validate(File::create(['uri' => $uri]), []));
  }

}

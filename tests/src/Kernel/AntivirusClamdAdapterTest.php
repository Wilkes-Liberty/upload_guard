<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\file\Entity\File;
use Drupal\upload_guard\Status;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Exercises the Antivirus 2.x adapter against a real local clamd socket.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class AntivirusClamdAdapterTest extends GuardTestBase {

  use ClamdTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'antivirus_core',
    'upload_guard_test_clamd',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $socket = $this->requireClamd();
    $this->installConfig(['antivirus_core']);
    $storage = $this->container->get('entity_type.manager')->getStorage('antivirus_scanner');
    $entity = $storage->create([
      'id' => 'local',
      'label' => 'Local daemon',
      'plugin' => 'upload_guard_clamd',
      'status' => TRUE,
      'configuration' => ['socket' => $socket],
    ]);
    $entity->save();
    $this->container->set('antivirus_core.scanners', $this->container->get('antivirus_core.scanner_factory')->getScanners());
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 1024,
      'scanners' => ['antivirus:local'],
    ]);
  }

  /**
   * The registry adapter maps live daemon verdicts and can be unselected.
   */
  public function testLiveAdapterAndRemoval(): void {
    $reader = $this->container->get(Status::class);
    $report = $reader->report();
    $this->assertTrue($report['ready'], print_r($report, TRUE));
    $this->assertSame(['antivirus:local' => 'ready'], $report['scanner_checks']);

    $clean = 'temporary://ok.txt';
    file_put_contents($clean, 'harmless sample');
    $this->assertCount(0, $this->container->get('file.validator')->validate(File::create(['uri' => $clean]), []));

    $eicar = 'temporary://eicar.com';
    file_put_contents($eicar, $this->eicarBytes());
    $denied = $this->container->get('file.validator')->validate(File::create(['uri' => $eicar]), []);
    $this->assertCount(1, $denied);
    $this->assertSame('upload_guard.rejected', $denied[0]->getCode());
    $this->assertStringNotContainsString($eicar, (string) $denied[0]->getMessage());

    $this->setSetting('upload_guard', [
      'maximum_bytes' => 1024,
      'scanners' => ['clamav'],
    ]);
    $this->assertFalse($reader->report()['ready']);
    $this->assertSame(['clamav' => 'missing'], $reader->report()['scanner_checks']);
  }

}

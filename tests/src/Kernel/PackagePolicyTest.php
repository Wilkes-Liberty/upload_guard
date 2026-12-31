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
 * Checks the boundary between approved archives and ordinary file validation.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class PackagePolicyTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['antivirus_core'];

  /**
   * Configures one explicit integration in an isolated site.
   */
  private function configure(array $options): void {
    $this->setSetting('upload_guard', [
      'scan_scope' => 'integrations',
      'maximum_bytes' => 1024,
      'package_policies' => ['collection' => $options],
    ]);
  }

  /**
   * Approval cannot transfer to other bytes, contexts or ordinary uploads.
   */
  public function testIndependentReview(): void {
    $path = tempnam(sys_get_temp_dir(), 'review-');
    try {
      file_put_contents($path, 'original');
      $receipt = [
        'sha256' => hash_file('sha256', $path),
        'reviewer' => 'Independent review team',
        'evidence' => 'Scan record 42',
        'scanned_at' => time() - 60,
        'expires_at' => time() + 900,
        'verdict' => 'clean',
      ];
      $this->configure(['mode' => 'approved', 'approvals' => [$receipt]]);
      $service = $this->container->get('upload_guard.packages');
      $reader = $this->container->get(Status::class);
      $report = $reader->report();
      $this->assertTrue($report['ready']);
      $this->assertFalse($report['scanner_ready']);
      $this->assertSame($receipt['expires_at'], $report['package_policies']['collection']['renew_by']);
      $this->assertStringContainsString('UTC', implode(' ', $reader->checkMessages($report)));
      $this->assertStringNotContainsString('Scan record', json_encode($report));
      $this->assertFalse($service->status('other')['ready']);
      $this->assertNotNull($this->container->get('upload_guard.policy')->inspect(File::create(['uri' => $path])));
      $parse = static function (callable $scan) use ($path): array {
        $scan($path);
        return ['digest' => hash_file('sha256', $path)];
      };
      $this->assertSame($receipt['sha256'], $service->inspect('collection', $parse)['digest']);
      foreach ([
        ['verdict' => 'unknown'],
        ['expires_at' => time() - 1],
        ['expires_at' => time() + 91 * 86400],
        ['scanned_at' => time() + 300],
        ['sha256' => 'invalid'],
        ['reviewer' => ' '],
        ['evidence' => ''],
      ] as $override) {
        $this->configure(['mode' => 'approved', 'approvals' => [$override + $receipt]]);
        $this->assertFalse($reader->report()['ready']);
      }
      foreach ([
        ['mode' => 'approved', 'approvals' => []],
        ['mode' => 'approved', 'approvals' => [$receipt, $receipt]],
        ['mode' => 'on_demand'],
        ['mode' => 'skip'],
      ] as $invalid) {
        $this->configure($invalid);
        $this->assertFalse($service->status('collection')['ready']);
      }
      $this->configure(['mode' => 'approved', 'approvals' => [$receipt]]);
      file_put_contents($path, 'modified');
      $this->expectException(\RuntimeException::class);
      $service->inspect('collection', $parse);
    }
    finally {
      unlink($path);
    }
  }

  /**
   * A named enterprise provider must accept the archive and each member.
   */
  public function testRegistry(): void {
    $plugin = $this->createMock(AntiVirusPluginInterface::class);
    $plugin->method('isAvailable')->willReturn(TRUE);
    $provider = $this->createMock(AntiVirusScannerInterface::class);
    $provider->method('id')->willReturn('enterprise');
    $provider->method('status')->willReturn(TRUE);
    $provider->method('scanner')->willReturn($plugin);
    $provider->expects($this->exactly(2))->method('scan')->willReturn(
      new ScanResult(ScanOutcome::CLEAN),
      new ScanResult(ScanOutcome::UNKNOWN),
    );
    $this->container->set('antivirus_core.scanners', new ScannersList(['enterprise' => $provider]));
    $this->configure(['mode' => 'live', 'scanners' => ['antivirus:enterprise']]);
    $service = $this->container->get('upload_guard.packages');
    $this->assertTrue($service->status('collection')['ready']);
    $this->assertFalse($this->container->get('upload_guard.policy')->ready());
    $file = tempnam(sys_get_temp_dir(), 'review-');
    try {
      file_put_contents($file, 'archive');
      $this->expectException(\RuntimeException::class);
      $service->inspect('collection', static function (callable $scan) use ($file): array {
        $scan($file);
        file_put_contents($file, 'member');
        $scan($file);
        return [];
      });
    }
    finally {
      unlink($file);
    }
  }

}

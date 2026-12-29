<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard_audit_chain\Kernel;

use Drupal\audit_chain\AuditChainCollector;
use Drupal\audit_chain\AuditChainLoggerInterface;
use Drupal\clamav\Scanner;
use Drupal\Core\File\Exception\FileWriteException;
use Drupal\file\Entity\File;
use Drupal\file\FileInterface;
use Drupal\Tests\upload_guard\Kernel\GuardTestBase;
use Drupal\upload_guard_quarantine\Quarantine;
use Drupal\upload_guard_reports\Coverage;
use Drupal\upload_guard_storage\VerifiedWriter;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests package, storage and quarantine records against the actual audit store.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class DecisionAuditTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'clamav',
    'dblog',
    'key',
    'encrypt',
    'audit_chain',
    'upload_guard_audit_chain',
    'upload_guard_reports',
    'upload_guard_storage',
    'upload_guard_quarantine',
  ];

  /**
   * Isolated private and intake directories.
   */
  private string $directory;

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    $this->directory = realpath(sys_get_temp_dir()) . '/audit-' . bin2hex(random_bytes(10));
    mkdir($this->directory, 0700);
    mkdir($this->directory . '/private', 0700);
    mkdir($this->directory . '/pending', 0700);
    $this->setSetting('file_private_path', $this->directory . '/private');
    $this->setSetting('upload_guard_quarantine_directory', $this->directory . '/pending');
  }

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    if (!interface_exists(AuditChainLoggerInterface::class) || !class_exists(AuditChainCollector::class)) {
      $this->markTestSkipped('The optional Audit Chain integration is absent.');
    }
    parent::setUp();
    $this->installSchema('dblog', ['watchdog']);
    $this->installConfig(['system', 'user', 'field', 'file', 'audit_chain']);
    $this->installSchema('audit_chain', ['audit_chain_log', 'audit_chain_mutex']);
    $this->container->get('database')->insert('audit_chain_mutex')
      ->fields(['id' => 1, 'locked' => 1])->execute();
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 1048576,
      'max_concurrent_scans' => 1,
    ]);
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
   * Reads upload_guard rows in append order.
   *
   * @phpstan-impure
   */
  private function records(): array {
    return $this->container->get('database')->select('audit_chain_log', 'a')
      ->fields('a')->condition('channel', 'upload_guard')
      ->orderBy('id')->execute()->fetchAll();
  }

  /**
   * Asserts one safe entry for an operation.
   */
  private function assertEntry(object $entry, string $operation, string $verdict, string $policy, string $scheme, ?string $entityId = NULL): void {
    self::assertSame('upload_guard', $entry->channel);
    self::assertSame($operation, $entry->operation);
    $chain = $this->container->get('audit_chain.logger');
    $metadata = $chain->decodeMetadata((string) $entry->metadata);
    self::assertSame($verdict, $metadata['verdict']);
    self::assertSame($policy, $metadata['policy']);
    self::assertSame($scheme, $metadata['scheme']);
    self::assertArrayHasKey('size_bucket', $metadata);
    self::assertMatchesRegularExpression('/^(unknown|le_16k|le_1m|le_8m|le_32m|gt_32m)$/', $metadata['size_bucket']);
    self::assertArrayNotHasKey('filename', $metadata);
    self::assertArrayNotHasKey('uri', $metadata);
    self::assertArrayNotHasKey('path', $metadata);
    self::assertArrayNotHasKey('digest', $metadata);
    self::assertArrayNotHasKey('label', $metadata);
    self::assertNull($entry->entity_label);
    self::assertNull($entry->bundle);
    $encoded = json_encode([$entry, $metadata], JSON_THROW_ON_ERROR);
    self::assertStringNotContainsString('secret-report', $encoded);
    self::assertStringNotContainsString($this->directory, $encoded);
    self::assertStringNotContainsString('private://', $encoded);
    if ($entityId === NULL) {
      self::assertNull($entry->entity_type);
      self::assertSame('', $entry->entity_id);
    }
    else {
      self::assertSame('file', $entry->entity_type);
      self::assertSame($entityId, $entry->entity_id);
    }
  }

  /**
   * The coverage page names recorded operations without writing an entry.
   */
  public function testCoverage(): void {
    $report = Coverage::create($this->container)->report();
    $rows = [];
    foreach ($report['status']['#rows'] as [$label, $value]) {
      $rows[(string) $label] = (string) $value;
    }
    self::assertSame('Enabled', $rows['Audit Chain rejection logging']);
    self::assertSame('upload-guard-coverage-audit', $report['audit']['#attributes']['id']);
    $events = [];
    foreach ($report['audit']['#rows'] as [$label, $operation, $status]) {
      $events[(string) $label] = [(string) $operation, (string) $status];
    }
    self::assertSame(['validation_rejected', 'Recorded'], $events['Rejected file validation']);
    self::assertSame(['package_accepted, package_refused', 'Recorded'], $events['Private package inspection']);
    self::assertSame(['storage_refused', 'Recorded'], $events['Verified storage refusal']);
    self::assertSame(['quarantine_approved, quarantine_withheld', 'Recorded'], $events['Quarantine decision']);
    self::assertSame(['rescan_started, rescan_finished', 'Off'], $events['Existing file rescan']);
    self::assertSame(['file_gate_mint_withheld, file_gate_download_withheld', 'Off'], $events['Withheld File Gate mint or download']);
    $html = (string) $this->container->get('renderer')->renderInIsolation($report);
    self::assertStringContainsString('id="upload-guard-coverage-audit"', $html);
    self::assertStringNotContainsString('secret-report', $html);
    self::assertSame([], $this->records());
  }

  /**
   * An Audit Chain outage leaves security decisions in place.
   */
  public function testOutageLeavesDecisionsUnchanged(): void {
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_UNCHECKED);
    $writer = $this->container->get(VerifiedWriter::class);
    try {
      $writer->write('blocked', 'private://secret-report.txt');
      self::fail('Unchecked bytes were published.');
    }
    catch (FileWriteException $exception) {
      self::assertNotEmpty($exception->getMessage());
    }
    self::assertFileDoesNotExist($this->directory . '/private/secret-report.txt');
    self::assertCount(1, $this->records());

    $this->container->get('database')->delete('audit_chain_mutex')->condition('id', 1)->execute();
    $before = $this->records();
    try {
      $writer->write('blocked-again', 'private://secret-report.txt');
      self::fail('Unchecked bytes were published during an audit outage.');
    }
    catch (FileWriteException $exception) {
      self::assertNotEmpty($exception->getMessage());
    }
    self::assertFileDoesNotExist($this->directory . '/private/secret-report.txt');

    if (class_exists(\ZipArchive::class)) {
      $archive = $this->archive(['model.bin' => 'payload']);
      try {
        $this->container->get('upload_guard.package')->inspect($archive, static function (): void {
          throw new \LogicException('Unverified bytes reached a consumer.');
        });
        self::fail('An unchecked package was accepted during an audit outage.');
      }
      catch (\RuntimeException $exception) {
        self::assertNotEmpty($exception->getMessage());
      }
    }

    $stream = tmpfile();
    fwrite($stream, 'held');
    rewind($stream);
    $id = $this->container->get(Quarantine::class)->submit($stream);
    fclose($stream);
    $this->container->get('plugin.manager.queue_worker')->createInstance('upload_guard_quarantine')->processItem($id);
    self::assertSame(['state' => 'withheld'], $this->container->get(Quarantine::class)->status($id));
    $after = $this->records();
    self::assertCount(count($before), $after);
    self::assertSame(array_column($before, 'id'), array_column($after, 'id'));
    self::assertSame(array_column($before, 'operation'), array_column($after, 'operation'));
    $errors = $this->container->get('database')->select('watchdog', 'w')
      ->fields('w', ['message'])
      ->condition('type', 'upload_guard_audit_chain')
      ->condition('severity', 3)
      ->execute()->fetchCol();
    self::assertNotEmpty($errors);
    self::assertContains('Audit Chain could not record an Upload Guard decision.', $errors);
  }

  /**
   * A private ZIP inspection records exactly one accepted or refused entry.
   */
  public function testPackageInspection(): void {
    if (!class_exists(\ZipArchive::class)) {
      $this->markTestSkipped('ZIP inspection requires the PHP zip extension.');
    }
    $this->scanner()->expects($this->exactly(6))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_INFECTED,
    );
    $service = $this->container->get('upload_guard.package');
    $accepted = $this->archive(['scene.gltf' => '{"asset":{"version":"2.0"}}', 'data/mesh.bin' => "\x00\x01"]);
    $digest = $service->inspect($accepted, static function (array $entries, string $digest): string {
      return $digest;
    });
    self::assertNotSame('', $digest);
    $entries = $this->records();
    self::assertCount(1, $entries);
    $this->assertEntry($entries[0], 'package_accepted', 'accepted', 'upload_guard.package', 'private', (string) $accepted->id());
    self::assertTrue($this->container->get('audit_chain.logger')->verify()['ok']);

    $refused = $this->archive(['a.bin' => 'safe', 'b.bin' => 'withheld']);
    try {
      $service->inspect($refused, static function (): void {
        throw new \LogicException('Unverified bytes reached a consumer.');
      });
      self::fail('An infected package was accepted.');
    }
    catch (\RuntimeException $exception) {
      self::assertNotEmpty($exception->getMessage());
    }
    $entries = $this->records();
    self::assertCount(2, $entries);
    $this->assertEntry($entries[1], 'package_refused', 'refused', 'upload_guard.package', 'private', (string) $refused->id());
  }

  /**
   * A verified storage write refusal records one entry and publishes nothing.
   */
  public function testStorageRefusal(): void {
    $this->scanner()->expects($this->once())->method('scan')->willReturn(Scanner::FILE_IS_INFECTED);
    try {
      $this->container->get(VerifiedWriter::class)->write('blocked', 'private://secret-report.txt');
      self::fail('Infected bytes were published.');
    }
    catch (FileWriteException $exception) {
      self::assertNotEmpty($exception->getMessage());
    }
    self::assertFileDoesNotExist($this->directory . '/private/secret-report.txt');
    $entries = $this->records();
    self::assertCount(1, $entries);
    $this->assertEntry($entries[0], 'storage_refused', 'refused', 'upload_guard.storage', 'private');
    self::assertTrue($this->container->get('audit_chain.logger')->verify()['ok']);
  }

  /**
   * A quarantine worker records one approved entry and one withheld entry.
   */
  public function testQuarantineDecision(): void {
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_INFECTED);
    $service = $this->container->get(Quarantine::class);
    $worker = $this->container->get('plugin.manager.queue_worker')->createInstance('upload_guard_quarantine');
    foreach (['approved' => 'quarantine_approved', 'withheld' => 'quarantine_withheld'] as $state => $operation) {
      $stream = tmpfile();
      fwrite($stream, $state === 'approved' ? 'clean' : 'blocked');
      rewind($stream);
      $id = $service->submit($stream);
      fclose($stream);
      $worker->processItem($id);
      $worker->processItem($id);
      $result = $service->status($id);
      self::assertSame($state, $result['state']);
    }
    $entries = $this->records();
    self::assertCount(2, $entries);
    $this->assertEntry($entries[0], 'quarantine_approved', 'approved', 'upload_guard.quarantine', 'private');
    $this->assertEntry($entries[1], 'quarantine_withheld', 'withheld', 'upload_guard.quarantine', 'private');
    self::assertTrue($this->container->get('audit_chain.logger')->verify()['ok']);
  }

  /**
   * Creates a private managed ZIP without invoking the upload form.
   */
  private function archive(array $entries): FileInterface {
    $name = 'secret-report-' . bin2hex(random_bytes(4)) . '.zip';
    $zip = new \ZipArchive();
    self::assertTrue($zip->open($this->directory . '/private/' . $name, \ZipArchive::CREATE));
    foreach ($entries as $path => $data) {
      self::assertTrue($zip->addFromString($path, $data));
    }
    self::assertTrue($zip->close());
    $file = File::create([
      'uri' => 'private://' . $name,
      'filename' => $name,
      'uid' => 1,
    ]);
    $file->save();
    return $file;
  }

}

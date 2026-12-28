<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard_audit_chain\Kernel;

use Drupal\audit_chain\AuditChainLoggerInterface;
use Drupal\file\Entity\File;
use Drupal\file\Validation\FileValidationEvent;
use Drupal\KernelTests\KernelTestBase;
use Drupal\upload_guard_audit_chain\EventSubscriber\RejectionAudit;
use Drupal\upload_guard_reports\Coverage;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\Validator\ConstraintViolation;
use Symfony\Component\Validator\ConstraintViolationList;

/**
 * Tests rejected file validation against the actual audit store.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class RejectionAuditTest extends KernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system', 'user', 'field', 'file', 'key', 'encrypt',
    'audit_chain', 'upload_guard', 'upload_guard_audit_chain', 'upload_guard_reports',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    if (!interface_exists(AuditChainLoggerInterface::class)) {
      $this->markTestSkipped('The optional Audit Chain integration is absent.');
    }
    parent::setUp();
    $this->installEntitySchema('user');
    $this->installEntitySchema('file');
    $this->installConfig(['system', 'user', 'field', 'file', 'audit_chain']);
    $this->installSchema('audit_chain', ['audit_chain_log', 'audit_chain_mutex']);
    $this->container->get('database')->insert('audit_chain_mutex')
      ->fields(['id' => 1, 'locked' => 1])->execute();
    $this->setSetting('upload_guard', ['maximum_bytes' => 1024]);
  }

  /**
   * Reads the current audit rows after each validation.
   *
   * @phpstan-impure
   */
  private function records(): array {
    return $this->container->get('database')->select('audit_chain_log', 'a')
      ->fields('a')->execute()->fetchAll();
  }

  /**
   * The coverage page identifies the bridge without appending an entry.
   */
  public function testCoverage(): void {
    $report = Coverage::create($this->container)->report();
    $rows = [];
    foreach ($report['status']['#rows'] as [$label, $value]) {
      $rows[(string) $label] = (string) $value;
    }
    self::assertSame('Enabled', $rows['Audit Chain rejection logging']);
    self::assertSame([], $this->records());
  }

  /**
   * Storage failures leave the original rejection intact.
   */
  public function testRejectedUpload(): void {
    $file = File::create(['uri' => 'temporary://confidential.txt', 'filename' => 'confidential.txt']);
    $validator = $this->container->get('file.validator');
    $database = $this->container->get('database');

    // Core validation rejects this extension before the scanner runs.
    $invalid = $validator->validate($file, ['FileExtension' => ['extensions' => 'png']]);
    self::assertNotEmpty($invalid);
    self::assertSame([], $this->records());

    // No scanner is installed. Upload Guard must deny an unchecked file.
    $denied = $validator->validate($file, []);
    self::assertCount(1, $denied);
    self::assertSame('upload_guard.rejected', $denied[0]->getCode());
    $entries = $this->records();
    self::assertCount(1, $entries);
    $entry = $entries[0];
    self::assertSame('upload_guard', $entry->channel);
    self::assertSame('validation_rejected', $entry->operation);
    self::assertNull($entry->entity_type);
    self::assertNull($entry->bundle);
    self::assertSame('', $entry->entity_id);
    self::assertNull($entry->entity_label);
    $chain = $this->container->get('audit_chain.logger');
    self::assertSame([], $chain->decodeMetadata((string) $entry->metadata));
    self::assertTrue($chain->verify()['ok']);

    // Exercise Audit Chain's real refusal path in this isolated database.
    $database->delete('audit_chain_mutex')->condition('id', 1)->execute();
    $unavailable = $validator->validate($file, []);
    self::assertCount(1, $unavailable);
    self::assertSame($denied[0]->getCode(), $unavailable[0]->getCode());
    self::assertSame($denied[0]->getMessage(), $unavailable[0]->getMessage());
    self::assertCount(1, $this->records());
  }

  /**
   * Ignores ordinary events and counts multiple guard violations only once.
   */
  public function testScope(): void {
    $listener = $this->container->get(RejectionAudit::class);
    $file = File::create(['uri' => 'temporary://sample.txt']);
    $violations = new ConstraintViolationList();
    $event = new FileValidationEvent($file, $violations);
    $listener->record($event);
    $violations->add(new ConstraintViolation('Private message', NULL, [], $file, '', NULL, NULL, 'different.rejected'));
    $listener->record($event);
    $rejected = new ConstraintViolation('Private message', NULL, [], $file, '', NULL, NULL, 'upload_guard.rejected');
    $violations->add($rejected);
    $violations->add($rejected);
    $existing = File::create(['fid' => 5, 'uri' => 'private://existing.txt']);
    $existing->enforceIsNew(FALSE);
    self::assertFalse($existing->isNew());
    $listener->record(new FileValidationEvent($existing, $violations));
    $database = $this->container->get('database');
    $count = static fn() => (int) $database->select('audit_chain_log', 'a')->countQuery()->execute()->fetchField();
    self::assertSame(0, $count());
    $listener->record($event);
    self::assertSame(1, $count());
    self::assertCount(3, $violations);
  }

}

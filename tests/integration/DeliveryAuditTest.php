<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\audit_chain\AuditChainLoggerInterface;
use Drupal\clamav\Scanner;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\BinaryFileResponse;

/**
 * Exercises the optional audit of post-authorization refusals.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class DeliveryAuditTest extends DeliveryTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['key', 'encrypt', 'audit_chain'];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    if (!interface_exists(AuditChainLoggerInterface::class)) {
      $this->markTestSkipped('The optional Audit Chain integration is absent.');
    }
    parent::setUp();
    $this->installConfig(['system', 'user', 'audit_chain']);
    $this->installSchema('audit_chain', ['audit_chain_log', 'audit_chain_mutex']);
    $this->container->get('database')->insert('audit_chain_mutex')
      ->fields(['id' => 1, 'locked' => 1])->execute();
  }

  /**
   * Collects only this integration's records in append order.
   *
   * @phpstan-impure
   */
  private function records(): array {
    return $this->container->get('database')->select('audit_chain_log', 'a')
      ->fields('a')->condition('channel', 'upload_guard')
      ->orderBy('id')->execute()->fetchAll();
  }

  /**
   * Audit Chain alone does not opt the site into Upload Guard records.
   */
  public function testNoOptIn(): void {
    $file = $this->createAsset();
    $this->scanner()->expects($this->once())->method('scan')->willReturn(Scanner::FILE_IS_UNCHECKED);
    self::assertSame(503, $this->respond($this->mint($file))->getStatusCode());
    self::assertSame([], $this->records());
    $gate = $this->container->get('database')->select('audit_chain_log', 'a')
      ->fields('a')->condition('channel', 'file_gate')->execute()->fetchObject();
    self::assertIsObject($gate);
    self::assertSame('mint', $gate->operation);
  }

  /**
   * Only vetoes append, using the same file identifier as File Gate.
   */
  public function testWithheldResponses(): void {
    $this->enableModules(['upload_guard_audit_chain']);
    $file = $this->createAsset();
    $this->scanner()->expects($this->exactly(4))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_UNCHECKED,
    );
    $download = $this->download($file);
    self::assertInstanceOf(BinaryFileResponse::class, $this->respond($download));
    self::assertSame([], $this->records());

    file_put_contents($file->getFileUri(), 'replaced');
    $denied = $this->respond($download);
    self::assertSame(503, $denied->getStatusCode());
    self::assertSame('This file is unavailable for delivery.', $denied->getContent());
    $refused = $this->respond($this->mint($file));
    self::assertSame(503, $refused->getStatusCode());
    self::assertSame(['error' => $denied->getContent()], json_decode($refused->getContent(), TRUE));
    self::assertTrue($refused->headers->hasCacheControlDirective('no-store'));

    $entries = $this->records();
    self::assertSame(['file_gate_download_withheld', 'file_gate_mint_withheld'], array_column($entries, 'operation'));
    $chain = $this->container->get('audit_chain.logger');
    $upstream = $this->container->get('database')->select('audit_chain_log', 'a')
      ->fields('a', ['entity_id'])->condition('channel', 'file_gate')
      ->condition('operation', 'download')->execute()->fetchField();
    self::assertSame((string) $file->id(), $upstream);
    foreach ($entries as $entry) {
      self::assertSame('file', $entry->entity_type);
      self::assertSame($upstream, $entry->entity_id);
      self::assertNull($entry->entity_label);
      self::assertNull($entry->bundle);
      self::assertSame([], $chain->decodeMetadata((string) $entry->metadata));
    }
    self::assertTrue($chain->verify()['ok']);
  }

  /**
   * The bridge preserves both File Gate and Upload Guard denials.
   */
  public function testUnavailableAudit(): void {
    $this->enableModules(['upload_guard_audit_chain']);
    $file = $this->createAsset();
    $this->scanner()->expects($this->once())->method('scan')->willReturn(Scanner::FILE_IS_UNCHECKED);
    $this->config('file_gate.settings')->set('audit_require_keyed', TRUE)->save();
    $upstream = $this->respond($this->mint($file));
    self::assertSame(503, $upstream->getStatusCode());
    self::assertSame(['error' => 'Service unavailable.'], json_decode($upstream->getContent(), TRUE));
    self::assertSame([], $this->records());

    $this->config('file_gate.settings')->set('audit_require_keyed', FALSE)->save();
    $this->container->get('database')->delete('audit_chain_mutex')->condition('id', 1)->execute();
    $refused = $this->respond($this->mint($file));
    self::assertSame(503, $refused->getStatusCode());
    self::assertSame(['error' => 'This file is unavailable for delivery.'], json_decode($refused->getContent(), TRUE));
    self::assertSame([], $this->records());
  }

}

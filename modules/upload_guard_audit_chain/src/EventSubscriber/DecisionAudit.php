<?php

declare(strict_types=1);

namespace Drupal\upload_guard_audit_chain\EventSubscriber;

use Drupal\audit_chain\AuditChainCollector;
use Drupal\upload_guard\Event\GuardDecisionEvent;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

/**
 * Records package, storage and quarantine decisions.
 */
final class DecisionAudit implements EventSubscriberInterface {

  /**
   * Constructs the decision listener.
   */
  public function __construct(
    private readonly AuditChainCollector $collector,
    private readonly LoggerInterface $logger,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [GuardDecisionEvent::class => ['record']];
  }

  /**
   * Appends one collector entry. Logging failures leave the decision in place.
   */
  public function record(GuardDecisionEvent $event): void {
    try {
      $this->collector->collect('upload_guard', $this->operation($event), $this->metadata($event));
      $this->collector->flush();
    }
    catch (\Throwable) {
      try {
        $this->logger->error('Audit Chain could not record an Upload Guard decision.');
      }
      catch (\Throwable) {
        // Logging is unavailable. Leave the original decision in place.
      }
    }
  }

  /**
   * Maps a decision to the operation stored on the chain.
   */
  private function operation(GuardDecisionEvent $event): string {
    switch ($event->kind) {
      case GuardDecisionEvent::PACKAGE:
        return $event->verdict === GuardDecisionEvent::ACCEPTED
          ? 'package_accepted'
          : 'package_refused';

      case GuardDecisionEvent::STORAGE:
        return 'storage_refused';

      case GuardDecisionEvent::QUARANTINE:
        return $event->verdict === GuardDecisionEvent::APPROVED
          ? 'quarantine_approved'
          : 'quarantine_withheld';

      default:
        return $this->unknownKind($event->kind);
    }
  }

  /**
   * Rejects an unexpected decision kind at compile time when kinds grow.
   */
  private function unknownKind(string $kind): never {
    throw new \InvalidArgumentException($kind);
  }

  /**
   * Returns indexable entity keys plus coarse decision fields only.
   *
   * @return array<string, string>
   *   Metadata without filenames, paths, digests or scanner output.
   */
  private function metadata(GuardDecisionEvent $event): array {
    $metadata = [
      'verdict' => $event->verdict,
      'policy' => $event->policy,
      'scheme' => $event->scheme,
      'size_bucket' => $event->sizeBucket,
    ];
    if ($event->entityType !== NULL && $event->entityId !== NULL && $event->entityId !== '') {
      $metadata['entity_type'] = $event->entityType;
      $metadata['id'] = $event->entityId;
    }
    return $metadata;
  }

}

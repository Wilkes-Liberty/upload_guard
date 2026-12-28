<?php

declare(strict_types=1);

namespace Drupal\upload_guard_audit_chain\EventSubscriber;

use Drupal\audit_chain\AuditChainLoggerInterface;
use Drupal\file\Validation\FileValidationEvent;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

/**
 * Records a rejection without copying file or violation details.
 */
final class RejectionAudit implements EventSubscriberInterface {

  /**
   * Constructs the rejection listener.
   */
  public function __construct(
    private readonly AuditChainLoggerInterface $chain,
    private readonly LoggerInterface $logger,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // Upload Guard adds its violation at priority -100.
    return [FileValidationEvent::class => ['record', -110]];
  }

  /**
   * Appends at most one entry per rejected validation event.
   */
  public function record(FileValidationEvent $event): void {
    if (!$event->file->isNew()) {
      return;
    }
    foreach ($event->violations as $violation) {
      if ($violation->getCode() !== 'upload_guard.rejected') {
        continue;
      }
      try {
        $this->chain->log('upload_guard', 'validation_rejected');
      }
      catch (\Throwable) {
        // The original violation must survive even a shared database outage.
        try {
          $this->logger->error('Audit Chain could not record a rejected file validation.');
        }
        catch (\Throwable) {
          // Logging is unavailable. Leave the existing rejection in place.
        }
      }
      return;
    }
  }

}

<?php

declare(strict_types=1);

namespace Drupal\upload_guard\EventSubscriber;

use Drupal\upload_guard\UploadPolicy;
use Drupal\file\Validation\FileValidationEvent;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\Validator\ConstraintViolation;

/**
 * Checks incoming files after field validation and before storage.
 */
final class UploadValidationSubscriber implements EventSubscriberInterface {

  /**
   * Receives verified bytes only during the current upload handler call.
   */
  private ?\Closure $receiver = NULL;

  /**
   * Hands a snapshot to the optional storage integration during validation.
   */
  public function duringUpload(string $source, \Closure $receive, \Closure $upload): mixed {
    $previous = $this->receiver;
    $this->receiver = static fn(string $uri) => $uri === $source ? $receive : NULL;
    try {
      return $upload();
    }
    finally {
      $this->receiver = $previous;
    }
  }

  /**
   * Constructs the subscriber.
   */
  public function __construct(private readonly UploadPolicy $policy) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [FileValidationEvent::class => ['validate', -100]];
  }

  /**
   * Adds a violation for every result except an explicit clean scan.
   */
  public function validate(FileValidationEvent $event): void {
    // Existing references also validate when editing or removing attachments.
    // Replacing their bytes is a separate ingress requiring its own audit.
    if (!$event->file->isNew() || count($event->violations)) {
      return;
    }
    $callback = $this->receiver ? ($this->receiver)((string) $event->file->getFileUri()) : NULL;
    // Verified storage needs a clean snapshot even in integrations-only mode.
    if ($callback === NULL && $this->policy->scanScope() === 'integrations') {
      return;
    }
    $message = $this->policy->inspect($event->file, $callback);
    if ($message !== NULL) {
      $event->violations->add(new ConstraintViolation(
        $message, $message, [], $event->file, '', NULL,
        NULL, 'upload_guard.rejected',
      ));
    }
  }

}

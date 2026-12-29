<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

use Drupal\upload_guard\Event\GuardDecisionEvent;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;

/**
 * Publishes a decision without letting a listener change the outcome.
 */
final class DecisionEmitter {

  /**
   * Constructs the emitter.
   */
  public function __construct(
    private readonly EventDispatcherInterface $dispatcher,
  ) {}

  /**
   * Dispatches one decision. Listener failures are ignored.
   */
  public function emit(
    string $kind,
    string $verdict,
    string $policy,
    string $scheme,
    string $sizeBucket,
    ?string $entityType = NULL,
    ?string $entityId = NULL,
  ): void {
    try {
      $this->dispatcher->dispatch(new GuardDecisionEvent(
        $kind,
        $verdict,
        $policy,
        $scheme,
        $sizeBucket,
        $entityType,
        $entityId,
      ));
    }
    catch (\Throwable) {
      // Logging is optional. The original accept or refuse decision stands.
    }
  }

}

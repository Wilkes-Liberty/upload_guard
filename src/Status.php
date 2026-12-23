<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

use Drupal\clamav\EventSubscriber\FileValidationSubscriber;
use Drupal\Core\Extension\ModuleHandlerInterface;
use Drupal\file\Validation\FileValidationEvent;
use Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;

/**
 * Shares a fixed set of operational facts with trusted local consumers.
 */
final class Status {

  /**
   * Constructs the status reader.
   */
  public function __construct(
    private readonly UploadPolicy $policy,
    private readonly EventDispatcherInterface $dispatcher,
    private readonly ModuleHandlerInterface $modules,
  ) {}

  /**
   * Reports effective policy and listener wiring without reading files.
   */
  public function report(): array {
    $guard = 0;
    $original = 0;
    foreach ($this->dispatcher->getListeners(FileValidationEvent::class) as $callback) {
      if (is_array($callback)) {
        $guard += (int) ($callback[0] instanceof UploadValidationSubscriber);
        $original += (int) ($callback[0] instanceof FileValidationSubscriber);
      }
    }
    $scanner = $this->policy->ready();
    $validation = $guard === 1 && $original === 0;
    $limits = $this->policy->limits();
    return [
      'ready' => $scanner && $validation,
      'scanner_ready' => $scanner,
      'validation_ready' => $validation,
      'file_gate_enabled' => $this->modules->moduleExists('file_gate_upload_guard'),
      'maximum_bytes' => $limits['@bytes'],
      'signature_max_age_hours' => $limits['@hours'],
      'max_concurrent_scans' => $limits['@slots'],
      'maximum_seconds' => $limits['@seconds'],
    ];
  }

}

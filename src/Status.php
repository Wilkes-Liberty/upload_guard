<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

use Drupal\clamav\EventSubscriber\FileValidationSubscriber;
use Drupal\Core\Entity\EntityTypeManagerInterface;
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
    private readonly EntityTypeManagerInterface $entityTypes,
  ) {}

  /**
   * Reports effective policy and listener wiring without reading files.
   */
  public function report(): array {
    $coverage = $this->coverage();
    $health = $this->policy->health();
    $scanner = !array_diff($health, ['ready']);
    return [
      'ready' => $scanner && $coverage['validation_ready'],
      'scanner_ready' => $scanner,
      'scanner_checks' => $health,
    ] + $coverage;
  }

  /**
   * Reads effective limits and validator wiring without probing scanners.
   */
  public function coverage(): array {
    $guard = 0;
    $original = 0;
    foreach ($this->dispatcher->getListeners(FileValidationEvent::class) as $callback) {
      if (is_array($callback)) {
        $guard += (int) ($callback[0] instanceof UploadValidationSubscriber);
        $original += (int) ($callback[0] instanceof FileValidationSubscriber);
      }
    }
    // Antivirus can add entity constraints outside the event dispatcher.
    // Report conflicting wiring without disabling either site's protections.
    $constraints = $this->entityTypes->getDefinition('file')->getConstraints();
    $additional = array_intersect(['FileIsClean', 'FileIsNotInfected', 'FileIsScanned'], array_keys($constraints));
    $validation = $guard === 1 && $original === 0 && !$additional;
    $limits = $this->policy->limits();
    return [
      'verified_storage' => $this->modules->moduleExists('upload_guard_storage'),
      's3fs_enabled' => $this->modules->moduleExists('upload_guard_s3fs'),
      'validation_ready' => $validation,
      'file_gate_enabled' => $this->modules->moduleExists('file_gate_upload_guard'),
      'maximum_bytes' => $limits['@bytes'],
      'signature_max_age_hours' => $limits['@hours'],
      'max_concurrent_scans' => $limits['@slots'],
      'maximum_seconds' => $limits['@seconds'],
    ];
  }

}

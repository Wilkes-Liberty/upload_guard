<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

use Drupal\clamav\EventSubscriber\FileValidationSubscriber;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Extension\ModuleHandlerInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\file\Validation\FileValidationEvent;
use Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;

/**
 * Shares a fixed set of operational facts with trusted local consumers.
 */
final class Status {

  use StringTranslationTrait;

  /**
   * Constructs the status reader.
   */
  public function __construct(
    private readonly UploadPolicy $policy,
    private readonly EventDispatcherInterface $dispatcher,
    private readonly ModuleHandlerInterface $modules,
    private readonly EntityTypeManagerInterface $entityTypes,
    private readonly ?PackagePolicy $packages = NULL,
  ) {}

  /**
   * Reports effective policy and listener wiring without reading files.
   */
  public function report(): array {
    $coverage = $this->coverage();
    $health = $this->policy->health();
    $scanner = !array_diff($health, ['ready']);
    $packages = $this->packages?->report() ?? [];
    $required = !$packages || $coverage['scan_scope'] !== 'integrations'
      || $coverage['verified_storage'] || $coverage['file_gate_enabled']
      || $coverage['s3fs_enabled'] || $this->modules->moduleExists('upload_guard_rescan')
      || $this->modules->moduleExists('upload_guard_quarantine')
      || $this->modules->moduleExists('upload_guard_downloads');
    return [
      'ready' => (!$required || $scanner) && $coverage['validation_ready'] && !in_array(FALSE, array_column($packages, 'ready'), TRUE),
      'scanner_ready' => $scanner,
      'scanner_checks' => $health,
    ] + $coverage + ($packages ? [
      'package_policies' => $packages,
      'default_scanner_required' => $required,
    ] : []);
  }

  /**
   * Reports the active checks without disclosing a path or review record.
   */
  public function checkMessages(array $report): array {
    $checks = ($report['default_scanner_required'] ?? TRUE)
      ? $this->scannerMessages($report['scanner_checks'])
      : [$this->t('Package policies apply only to the integrations listed below. Other consumers still require their own live scanner.')];
    foreach ($report['package_policies'] ?? [] as $scope => $status) {
      $label = match ($status['mode']) {
        'approved' => $this->t('Independently scanned archives. Renew approvals before they expire.'),
        'on_demand' => $this->t('Local scanner starts when a package is submitted.'),
        'live' => $this->t('Live scanner service. Every required provider must return a clean result.'),
        default => $this->t('Invalid package policy.'),
      };
      $checks[] = $this->t('@scope — @label @state', [
        '@scope' => $scope,
        '@label' => $label,
        '@state' => $status['ready'] ? $this->t('Ready') : $this->t('Imports blocked. Ask the site operator to check the server settings.'),
      ]);
      if (isset($status['renew_by'])) {
        $checks[] = $this->t('Renew the earliest approval before @date UTC to keep imports available.', [
          '@date' => gmdate('Y-m-d H:i:s', $status['renew_by']),
        ]);
      }
    }
    return $checks;
  }

  /**
   * Explains safe scanner codes consistently on both administration pages.
   */
  public function scannerMessages(array $results): array {
    $messages = [
      'ready' => $this->t('Ready'),
      'invalid_byte_limit' => $this->t('Set the maximum upload size between 1 byte and 1 GiB.'),
      'invalid_selection' => $this->t('Choose at least one scanner and remove duplicate or invalid IDs.'),
      'missing' => $this->t('Install the scanner and verify its ID.'),
      'disabled' => $this->t('Enable the scanner.'),
      'allows_unchecked' => $this->t('Configure ClamAV to block unchecked files.'),
      'unsupported_transport' => $this->t('Choose a TCP or Unix socket connection.'),
      'invalid_signature_date' => $this->t('Check the daemon version response and UTC clock.'),
      'future_signatures' => $this->t('Check the server and daemon clocks.'),
      'stale_signatures' => $this->t('Update the signature database.'),
      'unavailable' => $this->t('Check the scanner connection and configuration.'),
    ];
    $checks = [];
    foreach ($results as $id => $code) {
      $checks[] = $this->t('@id — @message', ['@id' => $id, '@message' => $messages[$code] ?? $messages['unavailable']]);
    }
    return $checks;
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
      'scan_scope' => $this->policy->scanScope(),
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

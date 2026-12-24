<?php

declare(strict_types=1);

namespace Drupal\upload_guard_reports;

use Drupal\Core\Controller\ControllerBase;
use Drupal\upload_guard\Status;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Lists effective scanner checks and storage configuration without file data.
 */
final class Coverage extends ControllerBase {

  /**
   * Operational readiness reader.
   */
  private Status $reader;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    $controller = new static();
    $controller->reader = $container->get(Status::class);
    return $controller;
  }

  /**
   * Builds a read-only report without performing storage writes.
   */
  public function report(): array {
    $report = $this->reader->report();
    $rows = [
      [
        $this->t('Malware scanner'),
        $report['scanner_ready'] ? $this->t('Ready') : $this->t('Check scanner configuration, connectivity and signature age.'),
      ],
      [
        $this->t('File validation'),
        $report['validation_ready'] ? $this->t('Ready') : $this->t('Check for a missing or duplicate validator.'),
      ],
      [$this->t('Maximum file size in bytes'), (string) $report['maximum_bytes']],
    ];
    foreach ([
      'upload_guard_storage' => $this->t('Verified storage'),
      'upload_guard_s3fs' => $this->t('S3 File System writes'),
      'upload_guard_flysystem' => $this->t('Flysystem imports'),
      'upload_guard_quarantine' => $this->t('Deferred inspection'),
      'upload_guard_downloads' => $this->t('Private downloads'),
      'upload_guard_signed' => $this->t('Signed links'),
      'file_gate_upload_guard' => $this->t('File Gate'),
    ] as $module => $label) {
      $rows[] = [$label, $this->moduleHandler()->moduleExists($module) ? $this->t('Enabled') : $this->t('Off')];
    }
    $build['status'] = [
      '#type' => 'table',
      '#header' => [$this->t('Check'), $this->t('Current state')],
      '#rows' => $rows,
    ];
    $build['help'] = [
      '#markup' => $this->t('An enabled module does not confirm a working destination. Run drush upload-guard:probe private on a test site with Verified Storage enabled. Test each upload and download route separately.'),
    ];
    $fields = [];
    foreach ($this->entityTypeManager()->getStorage('field_config')->loadMultiple() as $field) {
      if (in_array($field->getType(), ['file', 'image'], TRUE)) {
        $scheme = $field->getFieldStorageDefinition()->getSetting('uri_scheme');
        $fields[] = [
          $field->id(),
          $scheme,
          $scheme === 'public' ? $this->t('Public links bypass Drupal download checks.') : $this->t('Verify access and delivery on the actual route.'),
        ];
      }
    }
    $build['fields'] = [
      '#type' => 'table',
      '#caption' => $this->t('Configured file and image fields'),
      '#header' => [$this->t('Field'), $this->t('Storage scheme'), $this->t('Review')],
      '#rows' => $fields,
      '#empty' => $this->t('No configurable file or image fields found.'),
    ];
    $build['#cache']['max-age'] = 0;
    return $build;
  }

}

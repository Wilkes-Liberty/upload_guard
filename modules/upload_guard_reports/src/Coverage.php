<?php

declare(strict_types=1);

namespace Drupal\upload_guard_reports;

use Drupal\Core\Controller\ControllerBase;
use Drupal\Core\Url;
use Drupal\upload_guard\Status;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Lists effective limits and storage configuration without file data.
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
    $report = $this->reader->coverage();
    $recorded = $this->state()->get('upload_guard.ready');
    $lastCheck = match ($recorded) {
      TRUE => $this->t('Ready'),
      FALSE => $this->t('Protection unavailable'),
      default => $this->t('No result recorded'),
    };
    $rows = [
      [
        $this->t('Scan scope'),
        $report['scan_scope'] === 'integrations'
          ? $this->t('Explicit integrations only')
          : $this->t('All new files during Drupal validation'),
      ],
      [$this->t('Upload readiness at last cron check'), $lastCheck],
      [
        $this->t('File validation'),
        $report['validation_ready'] ? $this->t('Ready') : $this->t('Check for a missing or duplicate validator.'),
      ],
      [$this->t('Maximum file size in bytes'), (string) $report['maximum_bytes']],
      [$this->t('Maximum ClamAV signature age in hours'), (string) $report['signature_max_age_hours']],
      [$this->t('Concurrent scan slots'), (string) $report['max_concurrent_scans']],
      [$this->t('Scan time limit in seconds'), (string) $report['maximum_seconds']],
    ];
    foreach ([
      'upload_guard_storage' => $this->t('Verified storage'),
      'upload_guard_s3fs' => $this->t('S3 File System writes'),
      'upload_guard_flysystem' => $this->t('Flysystem imports'),
      'upload_guard_quarantine' => $this->t('Deferred inspection'),
      'upload_guard_rescan' => $this->t('Existing file rescan'),
      'upload_guard_downloads' => $this->t('Private downloads'),
      'upload_guard_signed' => $this->t('Signed links'),
      'upload_guard_audit_chain' => $this->t('Audit Chain rejection logging'),
      'file_gate_upload_guard' => $this->t('File Gate'),
    ] as $module => $label) {
      $rows[] = [$label, $this->moduleHandler()->moduleExists($module) ? $this->t('Enabled') : $this->t('Off')];
    }
    $build['#attached']['library'][] = 'upload_guard_reports/coverage';
    $build['readiness'] = [
      '#type' => 'container',
      '#attributes' => [
        'id' => 'upload-guard-coverage-readiness',
        'class' => ['upload-guard-coverage-readiness'],
        'role' => 'status',
        'aria-live' => 'polite',
      ],
      'intro' => [
        '#markup' => '<p>' . $this->t('This page does not contact scanners. For a live check, use Reports → Status report or run drush upload-guard:status.') . '</p>',
      ],
    ];
    if ($recorded === FALSE) {
      $build['readiness']['alert'] = [
        '#markup' => '<p>' . $this->t('Upload Guard failed its last cron check. Open Reports → Status report to check current readiness.') . '</p>',
      ];
    }
    $settings = Url::fromRoute('upload_guard.settings');
    if ($settings->access()) {
      $build['settings'] = [
        '#type' => 'link',
        '#title' => $this->t('Manage upload limits'),
        '#url' => $settings,
      ];
    }
    $build['status'] = [
      '#type' => 'table',
      '#attributes' => [
        'id' => 'upload-guard-coverage-limits',
        'class' => ['upload-guard-coverage-limits'],
      ],
      '#header' => [$this->t('Check'), $this->t('Result')],
      '#rows' => $rows,
    ];
    $build['help'] = [
      '#markup' => '<p>' . $this->t('An enabled module does not confirm a working destination. Run drush upload-guard:probe private on a test site with Verified Storage enabled. Test each upload and download route separately.') . '</p>',
    ];
    $build['gaps'] = [
      '#type' => 'table',
      '#attributes' => [
        'id' => 'upload-guard-coverage-gaps',
        'class' => ['upload-guard-coverage-gaps'],
      ],
      '#caption' => $this->t('Writes this module does not intercept'),
      '#header' => [$this->t('Entry point'), $this->t('Review')],
      '#rows' => [
        [
          $this->t('PHP filesystem functions'),
          $this->t('Use the verified writer for untrusted bytes.'),
        ],
        [
          $this->t('Shell jobs and storage SDKs'),
          $this->t('Restrict credentials and publish through Drupal.'),
        ],
        [
          $this->t('Presigned browser uploads'),
          $this->t('Keep those destinations private until a verified import.'),
        ],
        [
          $this->t('Direct Flysystem writes'),
          $this->t('The Flysystem adapter imports only through its service.'),
        ],
        [
          $this->t('Custom download controllers'),
          $this->t('Private Downloads covers core private routes only.'),
        ],
      ],
    ];
    $audit = $this->moduleHandler()->moduleExists('upload_guard_audit_chain');
    $events = [
      [
        $this->t('Rejected file validation'),
        'validation_rejected',
        $audit ? $this->t('Recorded') : $this->t('Off'),
      ],
      [
        $this->t('Withheld File Gate mint or download'),
        'file_gate_mint_withheld, file_gate_download_withheld',
        $audit && $this->moduleHandler()->moduleExists('file_gate_upload_guard') ? $this->t('Recorded') : $this->t('Off'),
      ],
      [
        $this->t('Private package inspection'),
        'package_accepted, package_refused',
        $audit ? $this->t('Recorded') : $this->t('Off'),
      ],
      [
        $this->t('Verified storage refusal'),
        'storage_refused',
        $audit && $this->moduleHandler()->moduleExists('upload_guard_storage') ? $this->t('Recorded') : $this->t('Off'),
      ],
      [
        $this->t('Quarantine decision'),
        'quarantine_approved, quarantine_withheld',
        $audit && $this->moduleHandler()->moduleExists('upload_guard_quarantine') ? $this->t('Recorded') : $this->t('Off'),
      ],
      [
        $this->t('Existing file rescan'),
        'rescan_started, rescan_finished',
        $audit && $this->moduleHandler()->moduleExists('upload_guard_rescan') ? $this->t('Recorded') : $this->t('Off'),
      ],
    ];
    $build['audit'] = [
      '#type' => 'table',
      '#caption' => $this->t('Audit Chain records'),
      '#attributes' => [
        'id' => 'upload-guard-coverage-audit',
        'class' => ['upload-guard-coverage-audit'],
      ],
      '#header' => [
        $this->t('Event'),
        $this->t('Operation'),
        $this->t('Status'),
      ],
      '#rows' => $events,
      '#prefix' => '<p>' . $this->t('When recording is on, each listed event adds one entry on the upload_guard channel. Entries include the verdict, policy, storage scheme and size bucket. They never include filenames, paths, digests or scanner output. A logging failure leaves the original security decision in place.') . '</p>',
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
      '#attributes' => ['class' => ['upload-guard-coverage-fields']],
      '#header' => [$this->t('Field'), $this->t('Storage scheme'), $this->t('Review')],
      '#rows' => $fields,
      '#empty' => $this->t('No configurable file or image fields found.'),
    ];
    $build['#cache'] = [
      'max-age' => 0,
      'contexts' => ['user.permissions', 'languages:language_interface'],
      'tags' => ['config:field_storage_config_list'],
    ];
    return $build;
  }

}

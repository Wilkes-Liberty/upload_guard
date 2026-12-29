<?php

declare(strict_types=1);

namespace Drupal\upload_guard_rescan;

use Drupal\Core\Controller\ControllerBase;
use Drupal\Core\Url;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Lists rescan verdicts without paths or file contents.
 */
final class RescanReport extends ControllerBase {

  /**
   * Rescan service.
   */
  private Rescan $rescan;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    $controller = new static();
    $controller->rescan = $container->get(Rescan::class);
    return $controller;
  }

  /**
   * Builds a read-only report of the last run.
   */
  public function report(): array {
    $progress = $this->rescan->progress();
    $counts = $progress['counts'];
    $status = match ($progress['status']) {
      'running' => $this->t('Running'),
      'finished' => $this->t('Finished'),
      default => $this->t('No run recorded'),
    };
    $build['summary'] = [
      '#type' => 'container',
      '#attributes' => [
        'id' => 'upload-guard-rescan-summary',
        'class' => ['upload-guard-rescan-summary'],
        'role' => 'status',
        'aria-live' => 'polite',
      ],
      'intro' => [
        '#markup' => '<p>' . $this->t('This page does not contact scanners or change files. Run drush upload-guard:rescan to review existing files. Quarantine is a separate command and permission.') . '</p>',
      ],
    ];
    if ($this->moduleHandler()->moduleExists('upload_guard_reports')) {
      $build['summary']['coverage'] = [
        '#markup' => '<p>' . $this->t('Scanner limits and field destinations are listed under <a href=":url">Upload Guard coverage</a>.', [
          ':url' => Url::fromRoute('upload_guard_reports.coverage')->toString(),
        ]) . '</p>',
      ];
    }
    $build['status'] = [
      '#type' => 'table',
      '#header' => [$this->t('Check'), $this->t('Result')],
      '#rows' => [
        [$this->t('Last run'), $status],
        [$this->t('Clean'), (string) $counts['clean']],
        [$this->t('Rejected'), (string) $counts['rejected']],
        [$this->t('Unchecked'), (string) $counts['unchecked']],
      ],
    ];
    $rows = [];
    foreach ($this->rescan->reports() as $row) {
      $rows[] = [
        (string) $row['fid'],
        (string) $row['scheme'],
        (string) $row['verdict'],
        (string) ($row['digest'] ?? ''),
        (string) $row['signature'],
      ];
    }
    $build['results'] = [
      '#type' => 'table',
      '#attributes' => [
        'id' => 'upload-guard-rescan-results',
        'class' => ['upload-guard-rescan-results'],
      ],
      '#caption' => $this->t('Recorded verdicts'),
      '#header' => [
        $this->t('File ID'),
        $this->t('Scheme'),
        $this->t('Verdict'),
        $this->t('Digest'),
        $this->t('Signature'),
      ],
      '#rows' => $rows,
      '#empty' => $this->t('No files have been reviewed yet.'),
    ];
    $build['#cache'] = [
      'max-age' => 0,
      'contexts' => ['user.permissions', 'languages:language_interface'],
    ];
    return $build;
  }

}

<?php

declare(strict_types=1);

namespace Drupal\upload_guard\Hook;

use Drupal\Core\Extension\Requirement\RequirementSeverity;
use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Logger\LoggerChannelFactoryInterface;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Routing\RouteProviderInterface;
use Drupal\Core\State\StateInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;
use Drupal\upload_guard\Status;
use Drupal\upload_guard\UploadPolicy;

/**
 * Converts procedural hooks while remaining callable on Drupal 10.3.
 */
final class UploadGuardHooks {

  use StringTranslationTrait;

  /**
   * Constructs the hook implementations.
   */
  public function __construct(
    private readonly Status $status,
    private readonly UploadPolicy $policy,
    private readonly StateInterface $state,
    private readonly LoggerChannelFactoryInterface $loggerFactory,
    private readonly RouteProviderInterface $routeProvider,
  ) {}

  /**
   * Implements hook_help().
   */
  #[Hook('help')]
  public function help(string $route_name, RouteMatchInterface $route_match): ?string {
    if ($route_name !== 'help.page.upload_guard') {
      return NULL;
    }
    $output = '<p>' . $this->t('Upload Guard requires a clean result from every selected scanner when Drupal validates a new file. Unchecked or changed files are rejected.') . '</p>';
    $routes = $this->routeProvider->getRoutesByNames(['help.help_topic']);
    if ($routes) {
      $output .= '<p>' . $this->t('See <a href=":url">Verifying upload and download protection</a> for setup, access and verification.', [
        ':url' => Url::fromRoute('help.help_topic', ['id' => 'upload_guard.setup'])->toString(),
      ]) . '</p>';
    }
    else {
      $output .= '<p>' . $this->t('See the help topic Verifying upload and download protection for setup, access and verification.') . '</p>';
    }
    return $output;
  }

  /**
   * Implements hook_runtime_requirements().
   */
  #[Hook('runtime_requirements')]
  public function runtimeRequirements(): array {
    $report = $this->status->report();
    $ready = $report['ready'];
    $severity = $ready ? 0 : 2;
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
    foreach ($report['scanner_checks'] as $id => $code) {
      $checks[] = $this->t('@id — @message', ['@id' => $id, '@message' => $messages[$code]]);
    }
    if (!$report['validation_ready']) {
      $checks[] = $this->t('Check for missing or duplicate upload validators and conflicting antivirus file constraints.');
    }
    $checks[] = $report['verified_storage']
      ? $this->t('Verified storage covers Drupal uploads and filesystem service writes.')
      : $this->t('Verified storage is off. Review imports and writes that bypass validation.');
    if ($report['s3fs_enabled']) {
      $checks[] = $this->t('S3 File System protection is enabled. Verify bucket access and conditional writes separately.');
    }
    $checks[] = $this->t('Upload limit in bytes: @bytes. Concurrent scans: @slots. Time limit in seconds: @seconds.', $this->policy->limits());
    if (isset($report['scanner_checks']['clamav'])) {
      $checks[] = $this->t('Maximum ClamAV signature age in hours: @hours.', $this->policy->limits());
    }
    return [
      'upload_guard' => [
        'title' => $this->t('Upload Guard'),
        'value' => $ready ? $this->t('Ready') : $this->t('Protection unavailable'),
        'severity' => enum_exists(RequirementSeverity::class) ? RequirementSeverity::from($severity) : $severity,
        'description' => [
          '#theme' => 'item_list',
          '#items' => $checks,
        ],
      ],
    ];
  }

  /**
   * Implements hook_cron().
   */
  #[Hook('cron')]
  public function cron(): void {
    $ready = $this->status->report()['ready'];
    $previous = $this->state->get('upload_guard.ready');
    // Record transitions only, without file names or daemon details.
    if ($previous === $ready) {
      return;
    }
    $this->state->set('upload_guard.ready', $ready);
    $logger = $this->loggerFactory->get('upload_guard');
    if (!$ready) {
      $logger->error('Upload Guard readiness failed. Review the status report before accepting uploads.');
    }
    elseif ($previous === FALSE) {
      $logger->notice('Upload Guard readiness checks have recovered.');
    }
  }

}

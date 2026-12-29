<?php

declare(strict_types=1);

namespace Drupal\upload_guard_rescan\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Routing\RouteProviderInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;

/**
 * Converts procedural hooks while remaining callable on Drupal 10.3.
 */
final class RescanHooks {

  use StringTranslationTrait;

  /**
   * Constructs the hook implementations.
   */
  public function __construct(private readonly RouteProviderInterface $routeProvider) {}

  /**
   * Implements hook_help().
   */
  #[Hook('help')]
  public function help(string $route_name, RouteMatchInterface $route_match): ?string {
    if ($route_name !== 'help.page.upload_guard_rescan') {
      return NULL;
    }
    $output = '<p>' . $this->t('Upload Guard Rescan reviews files that were stored before Upload Guard was enabled. Each file uses the same scanners, size limit and signature freshness as new uploads.') . '</p>';
    $output .= '<p>' . $this->t('Runs are report-only by default. The report lists file ID, storage scheme, verdict, digest and scanner signature. It never includes paths or file contents. An interrupted run resumes at the last completed file ID.') . '</p>';
    $output .= '<p>' . $this->t('A scanner outage is recorded as unchecked, never clean. Moving rejected files requires the separate quarantine command and permission.') . '</p>';
    $routes = $this->routeProvider->getRoutesByNames(['upload_guard_rescan.report']);
    if ($routes) {
      $output .= '<p>' . $this->t('Open <a href=":url">Upload Guard rescan</a> to view the last run.', [
        ':url' => Url::fromRoute('upload_guard_rescan.report')->toString(),
      ]) . '</p>';
    }
    return $output;
  }

}

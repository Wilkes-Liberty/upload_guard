<?php

declare(strict_types=1);

namespace Drupal\upload_guard_reports\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;

/**
 * Converts procedural hooks while remaining callable on Drupal 10.3.
 */
final class ReportsHooks {

  use StringTranslationTrait;

  /**
   * Implements hook_help().
   */
  #[Hook('help')]
  public function help(string $route_name, RouteMatchInterface $route_match): ?string {
    if ($route_name !== 'help.page.upload_guard_reports') {
      return NULL;
    }
    $report = Url::fromRoute('upload_guard_reports.coverage')->toString();
    $output = '<p>' . $this->t('Upload Guard Reports shows scanner readiness, scan limits, optional integrations and configured file fields at <a href=":url">Reports → Upload Guard coverage</a> (<code>/admin/reports/upload-guard</code>). The page does not contact scanners or inspect user files.', [':url' => $report]) . '</p>';
    $output .= '<p>' . $this->t('Only accounts with the <em>@permission</em> permission can open the report. Grant that permission only to trusted operators. Restrict access is enabled on the permission.', [
      '@permission' => $this->t('View Upload Guard coverage'),
    ]) . '</p>';
    return $output;
  }

}

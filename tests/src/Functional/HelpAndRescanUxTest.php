<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Functional;

use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\Yaml\Yaml;

/**
 * Checks rescan help, report access and Tour selectors on live markup.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class HelpAndRescanUxTest extends UploadGuardFunctionalTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'help',
    'file',
    'filter',
    'user',
    'system',
    'clamav',
    'upload_guard',
    'upload_guard_reports',
    'upload_guard_rescan',
  ];

  /**
   * The submodule overview help page returns 200 and links to the report.
   */
  public function testHelpPageLinksToReport(): void {
    $account = $this->drupalCreateUser(['access help pages', 'view upload guard rescan']);
    $this->drupalLogin($account);
    $this->drupalGet('/admin/help/upload_guard_rescan');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->pageTextContains('report-only');
    $this->assertSession()->linkByHrefExists('/admin/reports/upload-guard/rescan');
  }

  /**
   * Operators with the rescan permission can open the report; others cannot.
   */
  public function testReportPermissionAndTourSelectors(): void {
    $denied = $this->drupalCreateUser([]);
    $this->drupalLogin($denied);
    $this->drupalGet('/admin/reports/upload-guard/rescan');
    $this->assertSession()->statusCodeEquals(403);

    $allowed = $this->drupalCreateUser(['view upload guard rescan']);
    $this->drupalLogin($allowed);
    $this->drupalGet('/admin/reports/upload-guard/rescan');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->pageTextContains('does not contact scanners or change files');
    $this->assertSession()->responseNotContains('private://');
    $this->assertSession()->responseNotContains('/var/lib/clamav');
    $file = dirname(__DIR__, 3) . '/modules/upload_guard_rescan/config/optional/tour.tour.upload_guard_rescan.yml';
    $this->assertFileExists($file);
    $data = Yaml::parseFile($file);
    foreach ($data['tips'] as $id => $tip) {
      $this->assertIsString($tip['selector']);
      $this->assertNotSame('', $tip['selector'], $id);
      $this->assertSession()->elementExists('css', $tip['selector']);
    }
  }

}

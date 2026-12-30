<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Functional;

use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\Yaml\Yaml;

/**
 * Checks module help and that coverage Tour selectors match live markup.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class HelpAndCoverageUxTest extends UploadGuardFunctionalTestBase {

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
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $list = $this->container->get('extension.list.module');
    if ($list->exists('help_topics')) {
      $this->container->get('module_installer')->install(['help_topics']);
      $this->rebuildAll();
    }
  }

  /**
   * The module overview help page returns 200 and links to the setup topic.
   */
  public function testHelpPageLinksToSetupTopic(): void {
    $account = $this->drupalCreateUser(['access help pages']);
    $this->drupalLogin($account);
    $this->drupalGet('/admin/help/upload_guard');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->linkByHrefExists('/admin/help/topic/upload_guard.setup');
    $this->clickLink('Verifying upload and download protection');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->addressEquals('/admin/help/topic/upload_guard.setup');
  }

  /**
   * Only authorized scanner administrators get the ClamAV configuration link.
   */
  public function testScannerSettingsLink(): void {
    $this->drupalLogin($this->drupalCreateUser(['administer upload guard settings']));
    $this->drupalGet('/admin/config/media/upload-guard');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->linkByHrefNotExists('/admin/config/media/clamav');
    $this->drupalLogin($this->drupalCreateUser([
      'administer upload guard settings',
      'administer clamav',
    ]));
    $this->drupalGet('/admin/config/media/upload-guard');
    $this->assertSession()->linkByHrefExists('/admin/config/media/clamav');
  }

  /**
   * The reports submodule help page explains the coverage report and access.
   */
  public function testReportsHelpPage(): void {
    $account = $this->drupalCreateUser(['access help pages']);
    $this->drupalLogin($account);
    $this->drupalGet('/admin/help/upload_guard_reports');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->pageTextContains('Reports → Upload Guard coverage');
    $this->assertSession()->linkByHrefExists('/admin/reports/upload-guard');
    $this->assertSession()->pageTextContains('View Upload Guard coverage');
    $this->assertSession()->pageTextContains('/admin/reports/upload-guard');
    $this->assertSession()->pageTextContains('trusted operators');
  }

  /**
   * Every packaged coverage Tour selector matches the rendered coverage page.
   */
  public function testTourSelectorsMatchCoveragePage(): void {
    $account = $this->drupalCreateUser(['view upload guard coverage']);
    $this->drupalLogin($account);
    $this->drupalGet('/admin/reports/upload-guard');
    $this->assertSession()->statusCodeEquals(200);
    foreach ($this->coverageTourTips() as $id => $tip) {
      $this->assertIsString($tip['selector']);
      $this->assertNotSame('', $tip['selector'], $id);
      $this->assertSession()->elementExists('css', $tip['selector']);
    }
  }

  /**
   * Reads tips from the packaged coverage Tour configuration.
   *
   * @return array<string, array<string, mixed>>
   *   Tips keyed by ID.
   */
  private function coverageTourTips(): array {
    $file = dirname(__DIR__, 3) . '/modules/upload_guard_reports/config/optional/tour.tour.upload_guard_coverage.yml';
    $this->assertFileExists($file);
    $data = Yaml::parseFile($file);
    $this->assertIsArray($data['tips']);
    return $data['tips'];
  }

}

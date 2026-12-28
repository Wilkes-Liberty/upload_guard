<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Functional;

use Drupal\block\Entity\Block;
use Drupal\user\Entity\Role;
use Drupal\user\RoleInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\Yaml\Yaml;

/**
 * Checks the coverage page and Tour with the core administration theme.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class CoverageTourTest extends UploadGuardFunctionalTestBase {

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'claro';

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'block',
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
    if (version_compare(\Drupal::VERSION, '11.5', '>=')) {
      $this->defaultTheme = 'default_admin';
    }
    parent::setUp();
    if (!$this->container->get('extension.list.module')->exists('tour')) {
      $this->markTestSkipped('Tour is not present in this codebase.');
    }
    $modules = ['tour'];
    if (version_compare(\Drupal::VERSION, '11.5', '>=')) {
      $modules[] = 'upload_guard_test_tour';
    }
    $this->container->get('module_installer')->install($modules);
    $this->rebuildAll();
    $this->config('system.theme')->set('admin', $this->defaultTheme)->save();
    // Drupal 10 core offers Tour in the toolbar. Contrib also has a block.
    if ($this->container->get('plugin.manager.block')->hasDefinition('tour_button_block')) {
      Block::create([
        'id' => 'ug_tour_button',
        'plugin' => 'tour_button_block',
        'region' => 'content',
        'theme' => $this->defaultTheme,
        'weight' => -10,
        'settings' => [
          'label' => 'Tour',
          'label_display' => '0',
        ],
      ])->save();
    }
    else {
      $this->container->get('module_installer')->install(['toolbar']);
      $this->rebuildAll();
    }
  }

  /**
   * Operators can open the report and its tour without exposing file paths.
   */
  public function testCoveragePageAndTour(): void {
    $role = Role::load(RoleInterface::AUTHENTICATED_ID);
    $this->assertNotNull($role);
    $role
      ->grantPermission('view upload guard coverage')
      ->grantPermission('access tour')
      ->save();
    $permissions = [
      'view upload guard coverage',
      'access tour',
      'access administration pages',
    ];
    if ($this->container->get('module_handler')->moduleExists('toolbar')) {
      $permissions[] = 'access toolbar';
    }
    $account = $this->drupalCreateUser($permissions);
    $this->drupalLogin($account);
    $this->drupalGet('/admin/reports/upload-guard');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->elementExists('css', '[role="status"]');
    $this->assertSession()->pageTextContains('Writes this module does not intercept');
    $this->assertSession()->pageTextContains('PHP filesystem functions');
    $this->assertSession()->responseNotContains('private://');
    $this->assertSession()->responseNotContains('/var/lib/clamav');
    $this->assertSession()->elementExists('css', '.js-tour-start-button, .js-tour-start-toolbar, #toolbar-tab-tour button');

    $file = dirname(__DIR__, 3) . '/modules/upload_guard_reports/config/optional/tour.tour.upload_guard_coverage.yml';
    $data = Yaml::parseFile($file);
    foreach ($data['tips'] as $id => $tip) {
      $this->assertIsString($tip['selector']);
      $this->assertNotSame('', $tip['selector'], $id);
      $this->assertSession()->elementExists('css', $tip['selector']);
    }

    $tour = $this->container->get('entity_type.manager')->getStorage('tour')->load('upload_guard_coverage');
    $this->assertNotNull($tour);
    $this->assertSame('upload_guard_reports.coverage', $tour->getRoutes()[0]['route_name']);
  }

}

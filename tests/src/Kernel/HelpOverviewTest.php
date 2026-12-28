<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\Core\Routing\RouteMatchInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Checks module overview help provided by hook_help().
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class HelpOverviewTest extends GuardTestBase {

  /**
   * Overview help is non-empty and links to the setup topic when available.
   */
  public function testHelpOverview(): void {
    $this->enableModules(['help']);
    if ($this->container->get('extension.list.module')->exists('help_topics')) {
      $this->enableModules(['help_topics']);
    }
    $this->container->get('router.builder')->rebuild();
    $match = $this->createMock(RouteMatchInterface::class);
    $output = upload_guard_help('help.page.upload_guard', $match);
    $this->assertIsString($output);
    $this->assertNotSame('', $output);
    $this->assertStringContainsString('Upload Guard', $output);
    if ($this->container->get('router.route_provider')->getRoutesByNames(['help.help_topic'])) {
      $this->assertStringContainsString('upload_guard.setup', $output);
      $this->assertStringContainsString('/admin/help/topic/upload_guard.setup', $output);
    }
    $this->assertNull(upload_guard_help('system.status', $match));
  }

  /**
   * Reports overview help names the coverage path and the viewing permission.
   */
  public function testReportsHelpOverview(): void {
    $this->enableModules(['help', 'upload_guard_reports']);
    $this->container->get('router.builder')->rebuild();
    $match = $this->createMock(RouteMatchInterface::class);
    $output = upload_guard_reports_help('help.page.upload_guard_reports', $match);
    $this->assertIsString($output);
    $this->assertStringContainsString('/admin/reports/upload-guard', $output);
    $this->assertStringContainsString('View Upload Guard coverage', $output);
    $this->assertNull(upload_guard_reports_help('help.page.upload_guard', $match));
  }

}

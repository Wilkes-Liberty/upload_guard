<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Functional;

use Drupal\FunctionalTests\Core\Recipe\RecipeTestTrait;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Applies each shipped recipe twice on a clean site and uninstalls cleanly.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class RecipeApplyTest extends UploadGuardFunctionalTestBase {

  use RecipeTestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system', 'user', 'path_alias'];

  /**
   * Each recipe is idempotent, grants no roles, and uninstalls cleanly.
   */
  public function testRecipesApplyTwiceAndUninstall(): void {
    $root = dirname(__DIR__, 3);
    $expected = [
      'api' => ['jsonapi', 'upload_guard', 'upload_guard_reports'],
      'coverage' => ['upload_guard', 'upload_guard_reports'],
      'media' => ['media', 'upload_guard', 'upload_guard_reports'],
      'private' => ['upload_guard', 'upload_guard_storage', 'upload_guard_downloads', 'upload_guard_reports'],
      'webform' => ['webform', 'upload_guard', 'upload_guard_reports'],
    ];
    foreach ($expected as $name => $modules) {
      if ($name === 'webform' && !$this->container->get('extension.list.module')->exists('webform')) {
        continue;
      }
      $path = $root . '/recipes/' . $name;
      $this->applyRecipe($path);
      $this->applyRecipe($path);
      foreach ($modules as $module) {
        $this->assertTrue($this->container->get('module_handler')->moduleExists($module), $module);
      }
      $this->assertFalse($this->container->get('module_handler')->moduleExists('upload_guard_mcp'));
    }
    $user_roles = $this->config('user.role.authenticated')->get('permissions') ?? [];
    $this->assertNotContains('view upload guard coverage', $user_roles);
    $this->assertNotContains('use upload guard mcp', $user_roles);

    $this->container->get('module_installer')->uninstall([
      'upload_guard_downloads',
      'upload_guard_storage',
      'upload_guard_reports',
      'upload_guard',
    ]);
    $this->rebuildAll();
    $this->assertFalse($this->container->get('module_handler')->moduleExists('upload_guard'));
    $this->assertNull($this->container->get('state')->get('upload_guard.ready'));
  }

}

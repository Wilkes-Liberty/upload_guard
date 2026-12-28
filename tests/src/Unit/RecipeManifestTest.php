<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Unit;

use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\Yaml\Yaml;

/**
 * Checks packaged recipes independently of a live site apply.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
final class RecipeManifestTest extends UnitTestCase {

  /**
   * Each recipe names existing modules and does not grant roles or permissions.
   */
  public function testRecipesRemainIndependent(): void {
    $root = dirname(__DIR__, 3);
    $recipes = [];
    foreach (scandir($root . '/recipes') as $name) {
      if ($name === '.' || $name === '..') {
        continue;
      }
      $file = $root . '/recipes/' . $name . '/recipe.yml';
      $this->assertFileExists($file);
      $recipes[$name] = Yaml::parseFile($file);
    }
    $this->assertSame(['api', 'coverage', 'media', 'private', 'webform'], array_keys($recipes));
    $modules = [];
    foreach ($recipes as $name => $recipe) {
      $this->assertArrayNotHasKey('config', $recipe, $name);
      $this->assertArrayNotHasKey('permissions', $recipe, $name);
      $this->assertIsList($recipe['install']);
      foreach ($recipe['install'] as $module) {
        $modules[$module] = TRUE;
        $this->assertDoesNotMatchRegularExpression('/grant|role/i', $module);
      }
    }
    $this->assertArrayHasKey('upload_guard_reports', $modules);
    $this->assertArrayNotHasKey('upload_guard_mcp', $modules);
    $this->assertArrayNotHasKey('upload_guard_audit_chain', $modules);
    $this->assertContains('upload_guard_storage', $recipes['private']['install']);
    $this->assertNotContains('upload_guard_storage', $recipes['media']['install']);
    $this->assertNotContains('upload_guard_storage', $recipes['api']['install']);
    $this->assertNotContains('upload_guard_storage', $recipes['webform']['install']);
    foreach (['media', 'jsonapi', 'webform', 'upload_guard_storage', 'upload_guard_downloads', 'upload_guard_reports'] as $module) {
      $this->assertTrue(isset($modules[$module]), $module);
    }
  }

}

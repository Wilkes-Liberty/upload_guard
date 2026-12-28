<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Unit;

use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\Yaml\Yaml;

/**
 * Checks which modules each packaged recipe explicitly installs.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
final class RecipeManifestTest extends UnitTestCase {

  /**
   * Every recipe enables validation and reporting without granting access.
   */
  public function testRecipesRemainIndependent(): void {
    $root = dirname(__DIR__, 3);
    $recipes = [];
    // Drupal scaffolding can add a README.txt alongside recipe directories.
    foreach (glob($root . '/recipes/*', GLOB_ONLYDIR) as $directory) {
      $file = $directory . '/recipe.yml';
      $this->assertFileExists($file);
      $recipes[basename($directory)] = Yaml::parseFile($file);
    }
    $base = ['upload_guard', 'upload_guard_reports'];
    $expected = [
      'api' => ['jsonapi', ...$base],
      'coverage' => $base,
      'media' => ['media', ...$base],
      'private' => [
        'upload_guard',
        'upload_guard_storage',
        'upload_guard_downloads',
        'upload_guard_reports',
      ],
      'webform' => ['webform', ...$base],
    ];
    $this->assertSame(array_keys($expected), array_keys($recipes));
    foreach ($recipes as $name => $recipe) {
      $this->assertArrayNotHasKey('config', $recipe, $name);
      $this->assertArrayNotHasKey('permissions', $recipe, $name);
      $this->assertSame($expected[$name], $recipe['install'], $name);
    }
  }

}

<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\Core\Cache\Cache;
use Drupal\Core\Session\AnonymousUserSession;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\upload_guard_reports\Coverage;
use Drupal\user\Entity\User;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\CssSelector\CssSelectorConverter;
use Symfony\Component\Yaml\Yaml;

/**
 * Checks coverage access, cache metadata and the optional Tour definition.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class CoverageAccessTest extends GuardTestBase {

  use UserCreationTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'clamav',
    'upload_guard_reports',
  ];

  /**
   * Operators with the coverage permission can read the report; others cannot.
   */
  public function testPermissionBoundary(): void {
    $this->scanner()->expects($this->never())->method('scan');
    $this->installConfig(['user', 'upload_guard_reports']);
    User::create(['uid' => 1, 'name' => 'root', 'status' => 1])->save();
    $denied = $this->createUser([]);
    $allowed = $this->createUser(['view upload guard coverage']);
    $access = $this->container->get('access_manager');
    $this->assertFalse($access->checkNamedRoute('upload_guard_reports.coverage', [], $denied));
    $this->assertFalse($access->checkNamedRoute('upload_guard_reports.coverage', [], new AnonymousUserSession()));
    $this->assertTrue($access->checkNamedRoute('upload_guard_reports.coverage', [], $allowed));
    $this->container->get('current_user')->setAccount($allowed);
    $build = Coverage::create($this->container)->report();
    $this->assertContains('user.permissions', $build['#cache']['contexts']);
    $this->assertSame(0, $build['#cache']['max-age']);
    $encoded = json_encode($build, JSON_THROW_ON_ERROR);
    $this->assertStringNotContainsString($allowed->getAccountName(), $encoded);
    $this->assertStringNotContainsString('/home/', $encoded);
    $account = User::load($allowed->id());
    foreach ($account->getRoles(TRUE) as $rid) {
      $account->removeRole($rid);
    }
    $account->save();
    $this->container->get('entity_type.manager')->getStorage('user')->resetCache();
    Cache::invalidateTags(['access_policies']);
    $revoked = User::load($allowed->id());
    $this->container->get('current_user')->setAccount($revoked);
    $this->assertFalse($revoked->hasPermission('view upload guard coverage'));
    $this->assertFalse($access->checkNamedRoute('upload_guard_reports.coverage', [], $revoked));
  }

  /**
   * The optional Tour is packaged and names the coverage route only.
   */
  public function testOptionalTour(): void {
    $file = dirname(__DIR__, 3) . '/modules/upload_guard_reports/config/optional/tour.tour.upload_guard_coverage.yml';
    $this->assertFileExists($file);
    $data = Yaml::parseFile($file);
    $this->assertSame('upload_guard_reports.coverage', $data['routes'][0]['route_name']);
    $this->assertSame(['tour', 'upload_guard_reports'], $data['dependencies']['module']);
    $this->assertArrayNotHasKey('module', $data);
    $this->assertSame('#upload-guard-coverage-readiness', $data['tips']['coverage_purpose']['selector']);
    $this->assertSame('#upload-guard-coverage-limits', $data['tips']['coverage_limits']['selector']);
    $this->assertSame('#upload-guard-coverage-gaps', $data['tips']['coverage_gaps']['selector']);
    $this->assertSame('#upload-guard-coverage-audit', $data['tips']['coverage_audit']['selector']);
    $encoded = json_encode($data, JSON_THROW_ON_ERROR);
    $this->assertStringNotContainsString('private://', $encoded);
    $this->assertStringNotContainsString('/srv/', $encoded);
    $this->scanner()->expects($this->never())->method('scan');
    $this->installConfig(['user', 'upload_guard_reports']);
    $allowed = $this->createUser(['view upload guard coverage']);
    $this->container->get('current_user')->setAccount($allowed);
    $build = Coverage::create($this->container)->report();
    $html = (string) $this->container->get('renderer')->renderInIsolation($build);
    $document = new \DOMDocument();
    $this->assertTrue($document->loadHTML($html, LIBXML_NOERROR));
    $xpath = new \DOMXPath($document);
    $converter = new CssSelectorConverter();
    foreach ($data['tips'] as $id => $tip) {
      $this->assertIsString($tip['selector']);
      $this->assertNotSame('', $tip['selector'], $id);
      $nodes = $xpath->query($converter->toXPath($tip['selector']));
      $this->assertNotFalse($nodes);
      $this->assertGreaterThan(0, $nodes->length, sprintf('Selector %s for tip %s matched no markup in %s', $tip['selector'], $id, $html));
    }
  }

}

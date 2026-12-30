<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Functional;

use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Checks access, size conversions and site-specific configuration ownership.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class SettingsFormTest extends UploadGuardFunctionalTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['upload_guard', 'upload_guard_reports', 'help'];

  /**
   * Only settings administrators may change limits or see setup links.
   */
  public function testSettings(): void {
    $path = '/admin/config/media/upload-guard';
    $assert = $this->assertSession();
    $this->drupalGet($path);
    $assert->statusCodeEquals(403);
    $this->drupalLogin($this->drupalCreateUser([
      'view upload guard coverage',
      'access help pages',
    ]));
    $this->drupalGet($path);
    $assert->statusCodeEquals(403);
    $this->drupalGet('/admin/reports/upload-guard');
    $assert->linkByHrefNotExists($path);
    $this->drupalGet('/admin/help/upload_guard');
    $assert->linkByHrefNotExists($path);
    $this->drupalLogin($this->drupalCreateUser([
      'administer upload guard settings',
      'access help pages',
      'access administration pages',
      'administer modules',
      'view upload guard coverage',
    ]));
    foreach (['/admin/help/upload_guard', '/admin/config/media', '/admin/modules', '/admin/reports/upload-guard'] as $page) {
      $this->drupalGet($page);
      $assert->linkByHrefExists($path);
    }
    $this->drupalGet($path);
    $assert->statusCodeEquals(200);
    $assert->linkByHrefExists('/admin/reports/upload-guard');
    $assert->pageTextContains('Set the maximum upload size');
    $assert->fieldValueEquals('maximum_bytes', '');
    $this->submitForm([
      'maximum_bytes' => '1025',
      'size_unit' => '1048576',
    ], 'Save configuration');
    $assert->pageTextContains('Choose a file size between');
    $this->assertSame(0, $this->config('upload_guard.settings')->get('maximum_bytes'));

    $this->submitForm([
      'scan_scope' => 'integrations',
      'maximum_bytes' => '32',
      'size_unit' => '1048576',
      'signature_max_age_hours' => '24',
      'maximum_seconds' => '90',
      'max_concurrent_scans' => '3',
    ], 'Save configuration');
    $assert->pageTextContains('The configuration options have been saved.');
    $assert->pageTextContains('Install the scanner and verify its ID.');
    $assert->fieldValueEquals('maximum_bytes', '32');
    $assert->fieldValueEquals('size_unit', '1048576');
    $config = $this->config('upload_guard.settings');
    $this->assertSame('integrations', $config->get('scan_scope'));
    $this->assertSame(33554432, $config->get('maximum_bytes'));
    $this->assertSame(24, $config->get('signature_max_age_hours'));
    $this->assertSame(90, $config->get('maximum_seconds'));
    $this->assertSame(3, $config->get('max_concurrent_scans'));
    $this->submitForm(['max_concurrent_scans' => '5'], 'Save configuration');
    $assert->pageTextNotContains('The configuration options have been saved.');
    $this->assertSame(3, $this->config('upload_guard.settings')->get('max_concurrent_scans'));
    $this->drupalGet($path);
    foreach ([['3', '1024'], ['1033', '1']] as [$size, $unit]) {
      $this->submitForm(['maximum_bytes' => $size, 'size_unit' => $unit], 'Save configuration');
      $assert->fieldValueEquals('maximum_bytes', $size);
      $assert->fieldValueEquals('size_unit', $unit);
      $this->assertSame((int) $size * (int) $unit, $this->config('upload_guard.settings')->get('maximum_bytes'));
    }
  }

  /**
   * Saving another limit must not export environment overrides or secrets.
   */
  public function testOverrides(): void {
    $this->writeSettings([
      'settings' => [
        'upload_guard' => (object) [
          'value' => [
            'scan_scope' => 'integrations',
            'maximum_bytes' => 2000,
            'clamav_database_directory' => '/hidden/scanner',
          ],
          'required' => TRUE,
        ],
      ],
      'config' => [
        'upload_guard.settings' => (object) [
          'value' => ['maximum_bytes' => 1000, 'maximum_seconds' => 25],
          'required' => TRUE,
        ],
      ],
    ]);
    $this->rebuildAll();
    $this->drupalLogin($this->drupalCreateUser(['administer upload guard settings']));
    $this->drupalGet('/admin/config/media/upload-guard');
    $assert = $this->assertSession();
    $assert->statusCodeEquals(200);
    $assert->linkByHrefNotExists('/admin/reports/upload-guard');
    $assert->pageTextContains('2,000 bytes');
    $assert->pageTextContains('Managed by a server setting');
    $assert->responseNotContains('/hidden/scanner');
    $assert->fieldNotExists('maximum_bytes');
    $assert->fieldNotExists('size_unit');
    $assert->fieldNotExists('scan_scope');
    $assert->pageTextContains('Explicit integrations only');
    $assert->fieldNotExists('maximum_seconds');
    $this->submitForm(['max_concurrent_scans' => '4'], 'Save configuration');
    $assert->pageTextContains('The configuration options have been saved.');
    $config = $this->config('upload_guard.settings');
    $this->assertSame(0, $config->get('maximum_bytes'));
    $this->assertSame('all', $config->get('scan_scope'));
    $this->assertSame(60, $config->get('maximum_seconds'));
    $this->assertSame(4, $config->get('max_concurrent_scans'));
    $this->assertNull($config->get('clamav_database_directory'));

    $this->writeSettings([
      'settings' => [
        'upload_guard' => (object) [
          'value' => [
            'scan_scope' => 'all',
            'maximum_bytes' => 0,
            'signature_max_age_hours' => 12,
            'max_concurrent_scans' => 1,
            'maximum_seconds' => 10,
          ],
          'required' => TRUE,
        ],
      ],
    ]);
    $this->rebuildAll();
    $this->drupalGet('/admin/config/media/upload-guard');
    $assert->pageTextContains('All limits are managed outside this form.');
    $assert->pageTextContains('Set the maximum upload size');
    $assert->buttonNotExists('Save configuration');
  }

}

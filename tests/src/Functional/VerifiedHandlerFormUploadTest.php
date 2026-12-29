<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Functional;

use Drupal\Tests\file\Functional\FileFieldCreationTrait;
use Drupal\Tests\node\Traits\ContentTypeCreationTrait;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Uploads through a managed_file widget with verified storage enabled.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class VerifiedHandlerFormUploadTest extends UploadGuardFunctionalTestBase {

  use ContentTypeCreationTrait;
  use FileFieldCreationTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'node',
    'field',
    'file',
    'user',
    'system',
    'clamav',
    'upload_guard',
    'upload_guard_storage',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->createContentType(['type' => 'article']);
    $this->createFileField('field_attachment', 'node', 'article');
  }

  /**
   * A clean managed-file upload must not 500 before scanners run.
   */
  public function testManagedFileUploadDoesNotTypeError(): void {
    $account = $this->drupalCreateUser([
      'create article content',
      'access content',
    ]);
    $this->drupalLogin($account);
    $path = $this->siteDirectory . '/clean.txt';
    file_put_contents($path, 'harmless sample');
    $this->drupalGet('/node/add/article');
    $this->submitForm([
      'title[0][value]' => 'Clean',
      'files[field_attachment_0]' => $path,
    ], 'Save');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->pageTextNotContains('The website encountered an unexpected error');
  }

}

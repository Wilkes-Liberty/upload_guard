<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Functional;

use Drupal\Tests\upload_guard\Kernel\ClamdTrait;
use Drupal\webform\Entity\Webform;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Checks Webform file elements against a real clamd socket.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class WebformUploadTest extends UploadGuardFunctionalTestBase {

  use ClamdTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'file',
    'user',
    'system',
    'filter',
    'clamav',
    'upload_guard',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    if (!$this->container->get('extension.list.module')->exists('webform')) {
      $this->markTestSkipped('Webform is not present in this codebase.');
    }
    $this->container->get('module_installer')->install(['webform']);
    $this->rebuildAll();
    $this->useLiveClamd(1024);
  }

  /**
   * The Webform UI accepts a clean file and refuses EICAR.
   */
  public function testWebformFileElement(): void {
    $webform = Webform::create([
      'id' => 'ug_upload',
      'title' => 'Upload check',
      'status' => TRUE,
    ]);
    $webform->setElements([
      'attachment' => [
        '#type' => 'managed_file',
        '#title' => 'Attachment',
        '#required' => TRUE,
        '#file_extensions' => 'txt',
      ],
    ]);
    $webform->save();
    $account = $this->drupalCreateUser(['access webform overview']);
    $this->drupalLogin($account);
    $clean = $this->siteDirectory . '/clean.txt';
    file_put_contents($clean, 'webform-ok');
    $this->drupalGet('/webform/ug_upload');
    $this->submitForm([
      'files[attachment]' => $clean,
    ], 'Submit');
    $this->assertSession()->pageTextNotContains('did not pass the security check');

    $eicar = $this->siteDirectory . '/eicar.txt';
    file_put_contents($eicar, $this->eicarBytes());
    $this->drupalGet('/webform/ug_upload');
    $this->submitForm([
      'files[attachment]' => $eicar,
    ], 'Submit');
    $this->assertSession()->pageTextContains('did not pass the security check');
    $this->assertSession()->pageTextNotContains($eicar);
  }

}

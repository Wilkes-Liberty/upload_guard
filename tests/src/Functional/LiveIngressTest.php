<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Functional;

use Drupal\file\Entity\File;
use Drupal\media\Entity\Media;
use Drupal\Tests\file\Functional\FileFieldCreationTrait;
use Drupal\Tests\media\Traits\MediaTypeCreationTrait;
use Drupal\Tests\node\Traits\ContentTypeCreationTrait;
use Drupal\Tests\node\Traits\NodeCreationTrait;
use Drupal\Tests\upload_guard\Kernel\ClamdTrait;
use Drupal\user\Entity\Role;
use Drupal\user\RoleInterface;
use GuzzleHttp\RequestOptions;
use PHPUnit\Framework\Attributes\Group;
use Psr\Http\Message\ResponseInterface;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Uploads through HTML, Media and JSON:API against a real clamd socket.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class LiveIngressTest extends UploadGuardFunctionalTestBase {

  use ClamdTrait;
  use ContentTypeCreationTrait;
  use FileFieldCreationTrait;
  use MediaTypeCreationTrait;
  use NodeCreationTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'node',
    'field',
    'file',
    'image',
    'media',
    'jsonapi',
    'serialization',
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
    $this->useLiveClamd(1024);
    $this->createContentType(['type' => 'page']);
    $this->createFileField('field_attachment', 'node', 'page');
    $this->createMediaType('file', ['id' => 'document', 'label' => 'Document']);
    $this->config('jsonapi.settings')->set('read_only', FALSE)->save();
    $this->container->get('router.builder')->rebuild();
    $role = Role::load(RoleInterface::AUTHENTICATED_ID);
    $this->assertNotNull($role);
    $role
      ->grantPermission('create page content')
      ->grantPermission('access content')
      ->grantPermission('create document media')
      ->grantPermission('view media')
      ->save();
  }

  /**
   * A node file widget accepts clean bytes and refuses EICAR.
   */
  public function testHtmlFormUpload(): void {
    $account = $this->drupalCreateUser(['create page content', 'access content']);
    $this->drupalLogin($account);
    $clean = $this->writeFixture('clean.txt', 'harmless sample');
    $this->drupalGet('/node/add/page');
    $this->submitForm([
      'title[0][value]' => 'Clean',
      'files[field_attachment_0]' => $clean,
    ], 'Save');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->pageTextContains('page Clean has been created');

    $eicar = $this->writeFixture('eicar.txt', $this->eicarBytes());
    $this->drupalGet('/node/add/page');
    $this->submitForm([
      'title[0][value]' => 'Blocked',
      'files[field_attachment_0]' => $eicar,
    ], 'Save');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->pageTextNotContains('page Blocked has been created');
    $this->assertSession()->pageTextContains('did not pass the security check');
    $this->assertSession()->pageTextNotContains($eicar);
  }

  /**
   * Media file sources use the same live scanner outcomes.
   */
  public function testMediaUpload(): void {
    $account = $this->drupalCreateUser([
      'create document media',
      'view media',
      'access content',
    ]);
    $this->drupalLogin($account);
    $clean = $this->writeFixture('media.txt', 'media-ok');
    $this->drupalGet('/media/add/document');
    $this->submitForm([
      'name[0][value]' => 'Safe',
      'files[field_media_file_0]' => $clean,
    ], 'Save');
    $this->assertSession()->pageTextContains('Document Safe has been created');
    $this->assertCount(1, Media::loadMultiple());

    $eicar = $this->writeFixture('eicar.txt', $this->eicarBytes());
    $this->drupalGet('/media/add/document');
    $this->submitForm([
      'name[0][value]' => 'Unsafe',
      'files[field_media_file_0]' => $eicar,
    ], 'Save');
    $this->assertSession()->pageTextNotContains('Document Unsafe has been created');
    $this->assertSession()->pageTextContains('did not pass the security check');
    $this->assertCount(1, Media::loadMultiple());
  }

  /**
   * JSON:API file fields refuse EICAR without exposing storage paths.
   */
  public function testJsonApiUpload(): void {
    $account = $this->drupalCreateUser([
      'create page content',
      'edit own page content',
      'access content',
    ]);
    $this->drupalLogin($account);
    $node = $this->createNode(['type' => 'page', 'title' => 'Api', 'uid' => $account->id()]);
    $csrf = $this->drupalGet('/session/token');
    $url = $this->buildUrl('/jsonapi/node/page/' . $node->uuid() . '/field_attachment', ['absolute' => TRUE]);
    $clean = $this->jsonApiUpload($url, $csrf, 'ok.txt', 'json-ok');
    $this->assertContains($clean->getStatusCode(), [200, 201]);
    $this->assertStringContainsString('ok.txt', (string) $clean->getBody());
    $this->assertCount(1, File::loadMultiple());

    $denied = $this->jsonApiUpload($url, $csrf, 'eicar.txt', $this->eicarBytes());
    $this->assertGreaterThanOrEqual(400, $denied->getStatusCode());
    $body = (string) $denied->getBody();
    $this->assertStringNotContainsString('temporary://', $body);
    $this->assertStringNotContainsString($this->eicarBytes(), $body);
  }

  /**
   * Writes a local fixture for the Mink file widget.
   */
  private function writeFixture(string $name, string $bytes): string {
    $path = $this->siteDirectory . '/' . $name;
    file_put_contents($path, $bytes);
    return $path;
  }

  /**
   * Posts binary bytes to a JSON:API file field using the logged-in session.
   */
  private function jsonApiUpload(string $url, string $csrf, string $filename, string $bytes): ResponseInterface {
    return $this->getHttpClient()->request('POST', $url, [
      RequestOptions::HTTP_ERRORS => FALSE,
      RequestOptions::COOKIES => $this->getSessionCookies(),
      RequestOptions::BODY => $bytes,
      RequestOptions::HEADERS => [
        'Content-Type' => 'application/octet-stream',
        'Accept' => 'application/vnd.api+json',
        'Content-Disposition' => 'file; filename="' . $filename . '"',
        'X-CSRF-Token' => $csrf,
      ],
    ]);
  }

}

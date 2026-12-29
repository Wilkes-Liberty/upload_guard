<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\file\Upload\FileUploadHandlerInterface;
use Drupal\file\Upload\FormFileUploader;
use Drupal\jsonapi\Controller\FileUpload;
use Drupal\upload_guard_storage\VerifiedUploadHandler;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Proves the decorated upload handler satisfies core's constructor contracts.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class UploadHandlerInterfaceTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'clamav',
    'serialization',
    'jsonapi',
    'upload_guard_storage',
  ];

  /**
   * The decorated handler can be injected into FormFileUploader and JSON:API.
   */
  public function testDecoratedHandlerSatisfiesCoreConstructors(): void {
    $handler = $this->container->get('file.upload_handler');
    $this->assertInstanceOf(VerifiedUploadHandler::class, $handler);
    $innerProperty = new \ReflectionProperty($handler::class, 'inner');
    $this->assertTrue($innerProperty->isPublic() || $innerProperty->isProtected());
    $this->assertTrue(is_callable([$innerProperty->getValue($handler), 'handleFileUpload']));
    if (interface_exists(FileUploadHandlerInterface::class)) {
      $this->assertInstanceOf(FileUploadHandlerInterface::class, $handler);
    }
    if (class_exists(FormFileUploader::class)) {
      $this->container->get(FormFileUploader::class);
    }
    $jsonApi = $this->container->has('jsonapi.file_upload')
      && class_exists(FileUpload::class)
      && interface_exists(FileUploadHandlerInterface::class);
    if ($jsonApi) {
      $this->container->get('jsonapi.file_upload');
    }
  }

}

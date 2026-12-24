<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Unit;

use Aws\S3\S3Client;
use Drupal\Core\File\Exception\FileWriteException;
use Drupal\Core\File\FileExists;
use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\StreamWrapper\StreamWrapperManagerInterface;
use Drupal\s3fs\S3fsServiceInterface;
use Drupal\s3fs\StreamWrapper\S3fsStream;
use Drupal\Tests\UnitTestCase;
use Drupal\upload_guard_s3fs\S3fsPublisher;
use PHPUnit\Framework\Attributes\Group;

/**
 * Exercises the S3FS upload contract using the installed AWS SDK model.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
final class S3fsPublisherTest extends UnitTestCase {

  /**
   * Verifies digest, conditional writes, provider errors and request isolation.
   */
  public function testWriteConditions(): void {
    $wrappers = $this->createMock(StreamWrapperManagerInterface::class);
    $wrappers->method('getViaUri')->willReturn($this->createMock(S3fsStream::class));
    $service = $this->createMock(S3fsServiceInterface::class);
    $service->method('getAmazonS3Client')->willReturn(new S3Client([
      'region' => 'us-east-1',
      'version' => 'latest',
      'credentials' => FALSE,
    ]));
    $backend = $this->createMock(FileSystemInterface::class);
    $publisher = new S3fsPublisher($wrappers, $backend, $service, $this->getConfigFactoryStub(['s3fs.settings' => ['read_only' => FALSE]]));
    $this->assertFalse($publisher->supports('https://example.com/sample'));
    $backend->expects($this->exactly(3))->method('copy')->willReturnCallback(function ($path, $uri, $mode) use ($publisher) {
      $params = [
        'SourceFile' => $path,
        'ServerSideEncryption' => 'AES256',
      ];
      $publisher->protect($params);
      $this->assertSame('SHA256', $params['ChecksumAlgorithm']);
      $this->assertSame('AES256', $params['ServerSideEncryption']);
      $this->assertSame(base64_encode(hash('sha256', 'checked', TRUE)), $params['ChecksumSHA256']);
      $this->assertSame($mode === FileExists::Error ? '*' : NULL, $params['IfNoneMatch'] ?? NULL);
      if ($uri === 'private://failed') {
        throw new FileWriteException('Failure from backend.');
      }
      return $uri;
    });
    foreach (['s3://first', 'private://failed', 'public://replace'] as $uri) {
      try {
        $publisher->publish('/snapshot', hash('sha256', 'checked'), $uri, $uri === 'public://replace');
        $this->assertNotSame('private://failed', $uri);
      }
      catch (FileWriteException $e) {
        $this->assertSame('private://failed', $uri);
        $this->assertSame('Failure from backend.', $e->getMessage());
      }
      $unrelated = [];
      $publisher->protect($unrelated);
      $this->assertSame([], $unrelated);
    }
  }

}

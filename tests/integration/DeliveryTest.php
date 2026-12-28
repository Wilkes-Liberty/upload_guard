<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/**
 * Exercises real File Gate grants, response checks and byte replacement.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class DeliveryTest extends DeliveryTestBase {

  /**
   * Confirms that the approved snapshot is served and changes are refused.
   */
  public function testDelivery(): void {
    $file = $this->createAsset();
    $uri = $file->getFileUri();
    $this->scanner()->expects($this->exactly(4))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_UNCHECKED,
    );

    $download = $this->download($file);
    $result = $this->respond($download);
    $this->assertInstanceOf(BinaryFileResponse::class, $result);
    file_put_contents($uri, 'replaced');
    ob_start();
    $result->sendContent();
    $this->assertSame('original', ob_get_clean());
    $this->assertSame(503, $this->respond($download)->getStatusCode());
    file_put_contents($uri, 'original');
    $this->assertSame(503, $this->respond($download)->getStatusCode());
    $this->assertSame(403, $this->respond($download, new Response('', 403))->getStatusCode());
  }

  /**
   * A clean scan and an existing binding never override a revoked grant.
   */
  public function testRevocation(): void {
    $file = $this->createAsset(3);
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $download = $this->download($file);
    self::assertInstanceOf(BinaryFileResponse::class, $this->respond($download));
    $jti = $download->query->get('jti');
    self::assertNotEmpty($jti);
    $revoke = Request::create('/api/file-gate/revoke', 'POST', [], [], [], [], json_encode(['jti' => $jti]));
    $revoke->attributes->set('_route', 'file_gate.revoke');
    $revoke->headers->set('Authorization', 'Basic ' . base64_encode('mint:test-key'));
    self::assertSame(204, $this->respond($revoke)->getStatusCode());
    $this->expectException(AccessDeniedHttpException::class);
    $this->respond($download);
  }

  /**
   * A previously usable link expires without a second inspection.
   */
  public function testExpiration(): void {
    $file = $this->createAsset();
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $download = $this->download($file);
    self::assertInstanceOf(BinaryFileResponse::class, $this->respond($download));
    $download->server->set('REQUEST_TIME', $download->query->getInt('exp') + 1);
    $stack = $this->container->get('request_stack');
    $stack->push($download);
    $this->expectException(AccessDeniedHttpException::class);
    try {
      $this->respond($download);
    }
    finally {
      $stack->pop();
    }
  }

  /**
   * Withholding a response does not restore a consumed grant.
   */
  public function testSingleUseOutage(): void {
    $file = $this->createAsset(1);
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_UNCHECKED,
    );
    $download = $this->download($file);
    $refused = $this->respond($download);
    self::assertSame(503, $refused->getStatusCode());
    self::assertTrue($refused->headers->hasCacheControlDirective('no-store'));
    self::assertNotInstanceOf(BinaryFileResponse::class, $refused);
    $this->expectException(AccessDeniedHttpException::class);
    $this->respond($download);
  }

  /**
   * File Gate authorization failures stay 403 and omit storage locations.
   */
  public function testAuthorizationDistinctFromScanFailure(): void {
    $file = $this->createAsset();
    $this->scanner()->expects($this->exactly(3))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_UNCHECKED,
    );
    $download = $this->download($file);
    $ok = $this->respond($download);
    $this->assertInstanceOf(BinaryFileResponse::class, $ok);
    $denied = $this->respond($download, new Response('Forbidden', 403));
    $this->assertSame(403, $denied->getStatusCode());
    $this->assertSame('Forbidden', $denied->getContent());
    $this->assertStringNotContainsString('private://', $denied->getContent());
    $this->assertStringNotContainsString((string) $file->getFileUri(), $denied->getContent());

    $outage = $this->respond($this->mint($file));
    $this->assertSame(503, $outage->getStatusCode());
    $this->assertSame(['error' => 'This file is unavailable for delivery.'], json_decode($outage->getContent(), TRUE));
    $this->assertStringNotContainsString('private://', $outage->getContent());
    $this->assertTrue($outage->headers->hasCacheControlDirective('no-store'));
  }

}

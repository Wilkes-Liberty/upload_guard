<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\Core\File\FileSystemInterface;
use Drupal\entity_test\Entity\EntityTest;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\file\Entity\File;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Exercises real File Gate grants, response checks and byte replacement.
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class DeliveryTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['clamav', 'entity_test', 'file_gate', 'file_gate_upload_guard'];

  /**
   * Temporary directory for real file delivery.
   */
  private string $privateDirectory;

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    // Register the actual private wrapper before building the container.
    $this->privateDirectory = sys_get_temp_dir() . '/guard-' . bin2hex(random_bytes(12));
    mkdir($this->privateDirectory, 0700);
    $this->setSetting('file_private_path', $this->privateDirectory);
  }

  /**
   * {@inheritdoc}
   */
  protected function tearDown(): void {
    if (isset($this->privateDirectory)) {
      $this->container->get('file_system')->deleteRecursive($this->privateDirectory);
    }
    parent::tearDown();
  }

  /**
   * Resolves the installed route controller and runs response subscribers.
   */
  private function respond(Request $request, ?Response $response = NULL): Response {
    if (!$response) {
      $route = $this->container->get('router.route_provider')->getRouteByName($request->attributes->get('_route'));
      $request->attributes->set('_controller', $route->getDefault('_controller'));
      $controller = $this->container->get('controller_resolver')->getController($request);
      $this->assertIsCallable($controller);
      $response = $controller($request);
    }
    $event = new ResponseEvent($this->container->get('http_kernel'), $request, HttpKernelInterface::MAIN_REQUEST, $response);
    $this->container->get('event_dispatcher')->dispatch($event, KernelEvents::RESPONSE);
    return $event->getResponse();
  }

  /**
   * Confirms that the approved snapshot is served and changes are refused.
   */
  public function testDelivery(): void {
    $this->installEntitySchema('entity_test');
    $this->installConfig(['file_gate']);
    $this->config('file_gate.settings')->set('download_secret', 'test-key')->save();
    $storage = FieldStorageConfig::create([
      'entity_type' => 'entity_test',
      'field_name' => 'field_asset',
      'type' => 'file',
      'settings' => ['uri_scheme' => 'private'],
    ]);
    $storage->setThirdPartySetting('file_gate', 'gated', TRUE)
      ->setThirdPartySetting('file_gate', 'method', 'signed_url')->save();
    FieldConfig::create([
      'field_storage' => $storage,
      'bundle' => 'entity_test',
    ])->save();
    $dir = 'private://samples';
    $this->container->get('file_system')->prepareDirectory($dir, FileSystemInterface::CREATE_DIRECTORY);
    $uri = $dir . '/asset.txt';
    file_put_contents($uri, 'original');
    $file = File::create(['uri' => $uri, 'status' => 1]);
    $file->save();
    $host = EntityTest::create(['name' => 'Example', 'field_asset' => ['target_id' => $file->id()]]);
    $host->save();
    $this->container->get('file.usage')->add($file, 'file', 'entity_test', (string) $host->id());
    $this->scanner()->expects($this->exactly(4))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_UNCHECKED,
    );

    $mint = Request::create('/api/file-gate/mint', 'POST', [], [], [], [], json_encode(['file' => $file->uuid()]));
    $mint->attributes->set('_route', 'file_gate.mint');
    $mint->headers->set('Authorization', 'Basic ' . base64_encode('mint:test-key'));
    $grant = $this->respond($mint);
    $this->assertSame(200, $grant->getStatusCode());
    $download = Request::create(json_decode($grant->getContent(), TRUE)['path']);
    $download->attributes->set('_route', 'file_gate.download');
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

}

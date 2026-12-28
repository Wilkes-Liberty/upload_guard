<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\Core\File\FileSystemInterface;
use Drupal\entity_test\Entity\EntityTest;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\file\Entity\File;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Shared fixtures for the optional File Gate integration.
 */
abstract class DeliveryTestBase extends GuardTestBase {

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
  protected function respond(Request $request, ?Response $response = NULL): Response {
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
   * Saves a private file referenced by a field requiring signed grants.
   */
  protected function createAsset(int $maxUses = 0): File {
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
      ->setThirdPartySetting('file_gate', 'method', 'signed_url')
      ->setThirdPartySetting('file_gate', 'method_settings', ['max_uses' => $maxUses])->save();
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
    return $file;
  }

  /**
   * Prepares a server-to-server mint request.
   */
  protected function mint(File $file): Request {
    $mint = Request::create('/api/file-gate/mint', 'POST', [], [], [], [], json_encode(['file' => $file->uuid()]));
    $mint->attributes->set('_route', 'file_gate.mint');
    $mint->headers->set('Authorization', 'Basic ' . base64_encode('mint:test-key'));
    return $mint;
  }

  /**
   * Requests a grant and prepares a download with the returned signed path.
   */
  protected function download(File $file): Request {
    $grant = $this->respond($this->mint($file));
    $this->assertSame(200, $grant->getStatusCode());
    $download = Request::create(json_decode($grant->getContent(), TRUE)['path']);
    $download->attributes->set('_route', 'file_gate.download');
    return $download;
  }

}

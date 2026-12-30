<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\Core\File\Exception\FileException;
use Drupal\Core\File\Exception\FileWriteException;
use Drupal\Core\KeyValueStore\KeyValueStoreExpirableInterface;
use Drupal\file\Entity\File;
use Drupal\upload_guard_downloads\PrivateDelivery;
use Drupal\upload_guard_flysystem\FlysystemImport;
use Drupal\upload_guard_quarantine\Quarantine;
use Drupal\upload_guard\Status;
use Drupal\upload_guard_reports\Coverage;
use Drupal\upload_guard_signed\SignedDownload;
use Drupal\user\Entity\User;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\HttpKernelInterface;

/**
 * Exercises delivery, reporting and queue integration with real Drupal files.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class ExtensionsTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'clamav',
    'upload_guard_storage',
    'upload_guard_downloads',
    'upload_guard_signed',
    'upload_guard_reports',
    'upload_guard_flysystem',
    'upload_guard_quarantine',
  ];

  /**
   * Unique test directory.
   */
  private string $directory;

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    $this->directory = realpath(sys_get_temp_dir()) . '/intake-' . bin2hex(random_bytes(10));
    mkdir($this->directory, 0700);
    mkdir($this->directory . '/private', 0700);
    mkdir($this->directory . '/pending', 0700);
    $this->setSetting('file_private_path', $this->directory . '/private');
    $this->setSetting('upload_guard_quarantine_directory', $this->directory . '/pending');
  }

  /**
   * {@inheritdoc}
   */
  protected function tearDown(): void {
    if (isset($this->directory)) {
      $this->container->get('file_system')->deleteRecursive($this->directory);
    }
    parent::tearDown();
  }

  /**
   * Checks fresh snapshots, changed sources and withheld responses.
   */
  public function testDelivery(): void {
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_INFECTED);
    $uri = 'private://sample.txt';
    file_put_contents($uri, 'original');
    $service = $this->container->get(PrivateDelivery::class);
    // Resolve the private URL through the inbound path processor and router.
    $this->container->get('router.builder')->rebuild();
    $request = Request::create('/system/files/sample.txt');
    $request->attributes->add($this->container->get('router.no_access_checks')->matchRequest($request));
    $event = new ResponseEvent($this->container->get('http_kernel'), $request, HttpKernelInterface::MAIN_REQUEST, new BinaryFileResponse($uri));
    $service->check($event);
    $response = $event->getResponse();
    $this->assertSame(200, $response->getStatusCode());
    $this->assertSame('none', $response->headers->get('Accept-Ranges'));
    file_put_contents($uri, 'changed');
    ob_start();
    $response->sendContent();
    $this->assertSame('original', ob_get_clean());
    $this->assertSame(503, $service->deliver(new BinaryFileResponse($uri), NULL, FALSE)->getStatusCode());
    $this->assertTrue($response->headers->hasCacheControlDirective('no-store'));
  }

  /**
   * Exercises a real queue claim, duplicate delivery and intake tampering.
   */
  public function testQueue(): void {
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $service = $this->container->get(Quarantine::class);
    $queue = $this->container->get('queue')->get('upload_guard_quarantine', TRUE);
    $worker = $this->container->get('plugin.manager.queue_worker')->createInstance('upload_guard_quarantine');
    foreach (['approved', 'withheld'] as $state) {
      $stream = tmpfile();
      fwrite($stream, 'original');
      rewind($stream);
      $id = $service->submit($stream);
      fclose($stream);
      $pending = $service->status($id);
      $this->assertSame(['state' => 'pending'], $pending);
      $item = $queue->claimItem();
      $this->assertIsObject($item);
      $this->assertSame($id, $item->data);
      $path = $this->directory . '/pending/upload-guard-' . $id;
      if ($state === 'withheld') {
        chmod($path, 0600);
        file_put_contents($path, 'changed');
      }
      $worker->processItem($id);
      $worker->processItem($id);
      $queue->deleteItem($item);
      $this->assertFileDoesNotExist($path);
      $result = $service->status($id);
      $this->assertSame($state, $result['state']);
      if ($state === 'approved') {
        $this->assertSame('original', file_get_contents($result['uri']));
      }
      else {
        $this->assertArrayNotHasKey('uri', $result);
      }
    }
    // Cleanup must leave unrelated files alone, even with a matching ID.
    $unrelated = $this->directory . '/pending/' . $id;
    file_put_contents($unrelated, 'unrelated');
    touch($unrelated, time() - 90000);
    $service->expire();
    $this->assertFileExists($unrelated);
  }

  /**
   * Worker loss and busy or expired intake withhold without a second release.
   */
  public function testQueueFailureModes(): void {
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'max_concurrent_scans' => 1,
    ]);
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $service = $this->container->get(Quarantine::class);
    $worker = $this->container->get('plugin.manager.queue_worker')->createInstance('upload_guard_quarantine');
    $stream = tmpfile();
    fwrite($stream, 'held');
    rewind($stream);
    $id = $service->submit($stream);
    fclose($stream);
    $store = $this->container->get('keyvalue.expirable')->get('upload_guard_quarantine');
    $this->assertInstanceOf(KeyValueStoreExpirableInterface::class, $store);
    $record = $store->get($id);
    $record['expires'] = 1;
    $store->setWithExpire($id, $record, 86400);
    $worker->processItem($id);
    $this->assertSame(['state' => 'withheld'], $service->status($id));
    $worker->processItem($id);
    $this->assertSame(['state' => 'withheld'], $service->status($id));
    $this->assertArrayNotHasKey('uri', $service->status($id));

    $this->assertFileDoesNotExist($this->directory . '/pending/upload-guard-' . $id);
  }

  /**
   * Shows configured limits and historical readiness without scanner traffic.
   */
  public function testCoverage(): void {
    $scanner = $this->scanner();
    $scanner->expects($this->never())->method('isEnabled');
    $scanner->expects($this->never())->method('version');
    $scanner->expects($this->never())->method('scan');
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 4096,
      'signature_max_age_hours' => 999,
      'max_concurrent_scans' => 9,
      'maximum_seconds' => -1,
      'scanners' => ['clamav', 'antivirus:private_scanner'],
    ]);
    $controller = Coverage::create($this->container);
    $build = $controller->report();
    $this->assertSame(0, $build['#cache']['max-age']);
    $rows = [];
    foreach ($build['status']['#rows'] as [$label, $value]) {
      $rows[(string) $label] = (string) $value;
    }
    $this->assertArrayNotHasKey('alert', $build['readiness']);
    $this->assertSame('No result recorded', $rows['Upload readiness at last cron check']);
    $this->assertSame('All new files during Drupal validation', $rows['Scan scope']);
    $this->assertSame('4096', $rows['Maximum file size in bytes']);
    $this->assertSame('168', $rows['Maximum ClamAV signature age in hours']);
    $this->assertSame('4', $rows['Concurrent scan slots']);
    $this->assertSame('1', $rows['Scan time limit in seconds']);
    $this->assertSame('Off', $rows['Audit Chain rejection logging']);
    $this->assertStringNotContainsString('private_scanner', implode(' ', $rows));
    $this->assertSame([
      'max-age' => 0,
      'contexts' => ['user.permissions', 'languages:language_interface'],
      'tags' => ['config:field_storage_config_list'],
    ], $build['#cache']);
    $this->assertSame('status', $build['readiness']['#attributes']['role']);
    $gaps = implode(' ', array_map(static fn(array $row): string => $row[0] . ' ' . $row[1], $build['gaps']['#rows']));
    $this->assertStringContainsString('PHP filesystem functions', $gaps);
    $this->assertStringNotContainsString($this->directory, $gaps);
    $this->assertStringNotContainsString('private://', json_encode($build, JSON_THROW_ON_ERROR));

    $this->container->get('state')->set('upload_guard.ready', FALSE);
    $unavailable = $controller->report();
    $this->assertSame('Protection unavailable', (string) $unavailable['status']['#rows'][0][1]);
    $this->assertArrayHasKey('alert', $unavailable['readiness']);
    $this->container->get('state')->set('upload_guard.ready', TRUE);
    $healthy = $controller->report();
    $this->assertSame('Ready', (string) $healthy['status']['#rows'][0][1]);
    $this->assertArrayNotHasKey('alert', $healthy['readiness']);
  }

  /**
   * The report shows an oversized byte limit even though policy rejects it.
   */
  public function testInvalidByteLimit(): void {
    $limit = 1073741825;
    $this->setSetting('upload_guard', ['maximum_bytes' => $limit]);
    $reader = $this->container->get(Status::class);
    $this->assertSame($limit, $reader->coverage()['maximum_bytes']);
    $this->assertSame(['configuration' => 'invalid_byte_limit'], $reader->report()['scanner_checks']);
  }

  /**
   * The coverage page keeps the last cron result while live status rechecks.
   */
  public function testCoverageDistinctFromLiveStatus(): void {
    $this->scanner(2 * 3600);
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'signature_max_age_hours' => 48,
    ]);
    $reader = $this->container->get(Status::class);
    $this->assertTrue($reader->report()['ready']);
    // A past failure can remain on record after readiness has recovered.
    $this->container->get('state')->set('upload_guard.ready', FALSE);
    $historical = Coverage::create($this->container)->report();
    $alert = (string) $historical['readiness']['alert']['#markup'];
    $this->assertStringContainsString('last cron check', $alert);
    $this->assertStringContainsString('current', $alert);
    $this->assertStringNotContainsString('will be refused', $alert);
    $this->container->get('state')->set('upload_guard.ready', TRUE);
    $this->setSetting('upload_guard', [
      'maximum_bytes' => 32,
      'signature_max_age_hours' => 1,
    ]);
    $this->assertFalse($reader->report()['ready']);
    $page = Coverage::create($this->container)->report();
    $this->assertSame('Ready', (string) $page['status']['#rows'][0][1]);
    $encoded = json_encode($page, JSON_THROW_ON_ERROR);
    $this->assertStringNotContainsString($this->directory, $encoded);
    $this->assertStringNotContainsString('sensitive', $encoded);
  }

  /**
   * Rejects partial Flysystem reads before the destination is published.
   */
  public function testIncompleteSource(): void {
    $mount = new class {

      /**
       * Advertises more bytes than the stream actually contains.
       */
      public function fileSize(string $key): int {
        return 10;
      }

      /**
       * Returns a short read.
       */
      public function readStream(string $key) {
        $stream = fopen('php://temp', 'w+b');
        fwrite($stream, 'short');
        rewind($stream);
        return $stream;
      }

    };
    $service = $this->container->get(FlysystemImport::class);
    try {
      $service->fromMount($mount, 'item', 'private://short.txt');
      $this->fail('An incomplete import was accepted.');
    }
    catch (FileWriteException $e) {
      $this->assertStringContainsString('incomplete', $e->getMessage());
      $this->assertFileDoesNotExist($this->directory . '/private/short.txt');
    }
  }

  /**
   * Imports a complete Flysystem object once and refuses a colliding rewrite.
   */
  public function testFlysystemImportAndCollision(): void {
    $this->scanner()->expects($this->once())->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $mount = new class {

      /**
       * Returns the advertised object length.
       */
      public function fileSize(string $key): int {
        return 8;
      }

      /**
       * Returns the full object stream.
       */
      public function readStream(string $key) {
        $stream = fopen('php://temp', 'w+b');
        fwrite($stream, 'complete');
        rewind($stream);
        return $stream;
      }

    };
    $service = $this->container->get(FlysystemImport::class);
    $uri = $service->fromMount($mount, 'item', 'private://complete.txt');
    $this->assertSame('private://complete.txt', $uri);
    $this->assertSame('complete', file_get_contents($uri));
    try {
      $service->fromMount($mount, 'item', 'private://complete.txt');
      $this->fail('A colliding Flysystem import was accepted.');
    }
    catch (FileException) {
      $this->assertSame('complete', file_get_contents($uri));
    }
  }

  /**
   * Requires authorized private access, a stable version and the same account.
   */
  public function testSigned(): void {
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $user = User::create(['name' => 'owner', 'status' => 1]);
    $user->save();
    $this->container->get('current_user')->setAccount($user);
    $uri = 'private://sample.txt';
    file_put_contents($uri, 'original');
    $file = File::create(['uri' => $uri, 'uid' => $user->id(), 'status' => 0]);
    $file->save();
    $service = $this->container->get(SignedDownload::class);
    $args = $service->issue($file)->getRouteParameters();
    $args['expires'] = (string) $args['expires'];
    $request = Request::create('/');
    $this->assertSame(200, $service->download($request, ...$args)->getStatusCode());
    file_put_contents($uri, 'different');
    $this->assertSame(503, $service->download($request, ...$args)->getStatusCode());
    $other = User::create(['name' => 'other', 'status' => 1]);
    $other->save();
    $this->container->get('current_user')->setAccount($other);
    $this->expectException(AccessDeniedHttpException::class);
    $service->download($request, ...$args);
  }

}

<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\file\Entity\File;
use Drupal\file\FileInterface;
use Drupal\upload_guard\PackageProfile;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Exercises private ZIP inspection with the real reader and policy.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class PackageInspectorTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['clamav'];

  /**
   * Isolated private storage.
   */
  private string $directory;

  /**
   * Temporary paths observed during a callback.
   */
  private array $paths = [];

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    $this->directory = sys_get_temp_dir() . '/packages-' . bin2hex(random_bytes(12));
    mkdir($this->directory, 0700);
    $this->setSetting('file_private_path', realpath($this->directory));
  }

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->setSetting('upload_guard', ['maximum_bytes' => 1048576, 'max_concurrent_scans' => 1]);
    if (!class_exists(\ZipArchive::class)) {
      $this->markTestSkipped('ZIP inspection requires the PHP zip extension.');
    }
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
   * Creates a private managed file without invoking the upload form.
   */
  private function archive(array $entries, ?\Closure $change = NULL): FileInterface {
    $name = bin2hex(random_bytes(8)) . '.zip';
    $zip = new \ZipArchive();
    $this->assertTrue($zip->open($this->directory . '/' . $name, \ZipArchive::CREATE));
    foreach ($entries as $path => $data) {
      $this->assertTrue($zip->addFromString($path, $data));
    }
    if ($change) {
      $change($zip);
    }
    $this->assertTrue($zip->close());
    $file = File::create(['uri' => 'private://' . $name, 'uid' => 1]);
    $file->save();
    return $file;
  }

  /**
   * Scans every member before handoff and cleans up even after consumer errors.
   */
  public function testPreviewAndConfirmation(): void {
    $this->scanner()->expects($this->exactly(6))->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $service = $this->container->get('upload_guard.package');
    $expected = ['scene.gltf' => '{"asset":{"version":"2.0"}}', 'data/mesh.bin' => "\x00\x01"];
    $file = $this->archive($expected);
    $digest = $service->inspect($file, function (array $entries, string $digest) use ($expected): string {
      $this->paths = $entries;
      $this->assertSame($expected, array_map('file_get_contents', $entries));
      foreach ($entries as $path) {
        $this->assertSame(0400, fileperms($path) & 0777);
      }
      return $digest;
    });
    $this->assertSame(hash_file('sha256', $file->getFileUri()), $digest);
    foreach ($this->paths as $path) {
      $this->assertFileDoesNotExist($path);
    }
    try {
      $service->inspect($file, function (array $entries): void {
        $this->paths = $entries;
        throw new \LogicException('Cancelled.');
      }, $digest);
      $this->fail('A cancellation was ignored.');
    }
    catch (\LogicException $exception) {
      $this->assertSame('Cancelled.', $exception->getMessage());
    }
    foreach ($this->paths as $path) {
      $this->assertFileDoesNotExist($path);
    }
  }

  /**
   * A late refusal must withhold the entire set.
   */
  public function testMemberRefused(): void {
    $this->scanner()->expects($this->exactly(3))->method('scan')->willReturn(Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_INFECTED);
    $this->reject($this->archive(['a.bin' => 'safe', 'b.bin' => 'withheld']));
  }

  /**
   * A stale signature database cannot authorize even a preview.
   */
  public function testStaleSignatures(): void {
    $this->scanner(49 * 3600)->expects($this->never())->method('scan');
    $this->reject($this->archive(['a.bin' => 'safe']));
  }

  /**
   * Rejects invalid structures, changed archives and unsupported file types.
   */
  public function testInvalidPackages(): void {
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    foreach (['../a.bin', '/a.bin', 'A\\a.bin', 'a//a.bin', 'a/b/c/d/e.bin', 'index.php', 'index.php.bin', 'a.zip'] as $name) {
      $this->reject($this->archive([$name => 'invalid']));
    }
    $this->reject($this->archive(['a.bin' => 'one', 'A.BIN' => 'two']));
    $this->reject($this->archive(['a.bin' => 'one', 'data/' => 'not a directory']));
    $short = $this->archive(['a.bin' => 'one']);
    $short->setSize($short->getSize() - 1);
    $this->reject($short);
    $short->setFileUri('public://other.zip');
    $this->reject($short);
    $this->reject($this->archive(['a.bin' => 'one', 'a.bin/b.bin' => 'two']));
    $this->reject($this->archive(['a.bin' => str_repeat('x', 500000)]));
    $this->reject($this->archive(['a.bin' => "PK\x03\x04hidden"]));
    $this->reject($this->archive(['a.bin' => '<?php echo 1;']));
    $this->reject($this->archive(['a.bin' => 'another'], function (\ZipArchive $zip): void {
      $this->assertTrue($zip->setExternalAttributesIndex(0, \ZipArchive::OPSYS_UNIX, 0120777 << 16));
    }));
    $this->reject($this->archive(['a.bin' => 'another'], function (\ZipArchive $zip): void {
      $this->assertTrue($zip->setEncryptionIndex(0, \ZipArchive::EM_AES_256, 'sample'));
    }));
    $entries = [];
    for ($i = 0; $i < 33; $i++) {
      $entries["$i.bin"] = 'data';
    }
    $this->reject($this->archive($entries));
    $this->reject($this->archive(['replacement.bin' => 'data']), str_repeat('0', 64));
  }

  /**
   * A trusted caller can request more entries without widening other imports.
   */
  public function testProfileIsolation(): void {
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $service = $this->container->get('upload_guard.package');
    $parts = ['settings.json' => '{"version":1}'];
    for ($i = 0; $i < 36; $i++) {
      $parts["a/b/c/d/e/$i.obj"] = "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n";
    }
    $file = $this->archive($parts);
    $this->reject($file);
    $profile = new PackageProfile(['obj', 'stl'], ['settings.json'], 37, 6, 1048576, 1048576);
    $read = function (array $entries, string $digest) use ($parts): string {
      $this->assertSame($parts, array_map('file_get_contents', $entries));
      return $digest;
    };
    $digest = $service->inspect($file, $read, NULL, $profile);
    $this->assertSame($digest, $service->inspect($file, $read, $digest, $profile));
    $this->reject($file);
    $this->reject($file, str_repeat('0', 64), $profile);
    $this->reject($this->archive($parts + ['overflow.obj' => 'x']), NULL, $profile);
    $this->reject($this->archive(['a/b/c/d/e/f/g.obj' => 'x']), NULL, $profile);
    $this->reject($this->archive(['nested/settings.json' => '{}']), NULL, $profile);
    $this->reject($this->archive(['arbitrary.json' => '{}']), NULL, $profile);
    $this->reject($this->archive(['extra.bin' => 'x']), NULL, $profile);
    $this->reject($this->archive(['dir/extra.php.obj' => 'x']), NULL, $profile);
    $this->reject($this->archive(['abc.obj' => "PK\x03\x04hidden"]), NULL, $profile);
    $this->reject($file, NULL, new PackageProfile(['obj'], ['settings.json'], 37, 6, 1024, 1048576));
    $this->reject($file, NULL, new PackageProfile(['obj'], ['settings.json'], 37, 6, 1048576, 1024));
  }

  /**
   * Site policy still caps a larger profile and individual scans.
   */
  public function testProfilePolicy(): void {
    $this->scanner()->expects($this->never())->method('scan');
    $file = $this->archive(['data.obj' => 'private']);
    $this->setSetting('upload_guard', ['maximum_bytes' => 32]);
    $this->reject($file, NULL, new PackageProfile(['obj'], [], 96, 8, 67108864, 100663296));
  }

  /**
   * Invalid provider options must fail rather than fall back to defaults.
   */
  public function testInvalidProfile(): void {
    foreach ([
      [['php']],
      [['json']],
      [['obj'], ['../settings.json']],
      [['obj'], ['data.php']],
      [['obj'], [], 97],
      [['obj'], [], 10, 9],
      [['obj'], [], 10, 8, 67108865],
      [['obj'], [], 10, 8, 1024, 100663297],
      [['obj'], [], 0],
    ] as $arguments) {
      try {
        new PackageProfile(...$arguments);
      }
      catch (\InvalidArgumentException $error) {
        $this->assertNotEmpty($error->getMessage());
        continue;
      }
      $this->fail('An unsupported provider profile was accepted.');
    }
  }

  /**
   * Verifies failure before the application receives any file paths.
   */
  private function reject(FileInterface $file, ?string $expected = NULL, ?PackageProfile $profile = NULL): void {
    $service = $this->container->get('upload_guard.package');
    try {
      $service->inspect($file, static function (): void {
        throw new \LogicException('Unverified bytes reached a consumer.');
      }, $expected, $profile);
    }
    catch (\RuntimeException $exception) {
      $this->assertNotEmpty($exception->getMessage());
      return;
    }
    $this->fail('An invalid package was accepted.');
  }

}

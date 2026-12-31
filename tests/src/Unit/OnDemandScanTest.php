<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Unit;

use Drupal\Tests\UnitTestCase;
use Drupal\upload_guard\OnDemandScan;
use PHPUnit\Framework\Attributes\Group;

/**
 * Exercises a real child process with a synthetic scanner and signatures.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
final class OnDemandScanTest extends UnitTestCase {

  private const LIMITS = ['@bytes' => 128, '@seconds' => 5, '@hours' => 1, '@slots' => 1];

  /**
   * Local test directory outside the web root.
   */
  private string $work;

  /**
   * Settings for the isolated scanner.
   */
  private array $options;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    if (DIRECTORY_SEPARATOR !== '/' || !function_exists('proc_open')) {
      $this->markTestSkipped('This test needs a POSIX host with process control.');
    }
    $this->work = realpath(sys_get_temp_dir()) . '/guard-' . bin2hex(random_bytes(12));
    mkdir($this->work, 0700);
    $this->options = [
      'mode' => 'on_demand',
      'executable' => $this->work . '/clamscan',
      'database' => $this->work,
    ];
    $this->signatures(time());
    $script = <<<'SCRIPT'
<?php
$files = array_slice($argv, array_search('--', $argv, TRUE) + 1);
$mode = file_get_contents(__DIR__ . '/mode');
file_put_contents(__DIR__ . '/log', json_encode([getcwd(), $files, array_map('file_get_contents', $files)]) . "\n", FILE_APPEND);
if ($mode === 'late') {
  sleep(10);
}
foreach ($files as $file) {
  echo "$file: OK\n";
  if ($mode === 'partial') {
    break;
  }
}
if ($mode === 'warning') {
  fwrite(STDERR, 'Scanner warning.');
}
if ($mode === 'changed') {
  unlink($files[0]);
  file_put_contents($files[0], 'changed');
}
exit($mode === 'error' ? 2 : ($mode === 'found' ? 1 : 0));
SCRIPT;
    file_put_contents($this->options['executable'], '#!' . PHP_BINARY . "\n" . $script);
    chmod($this->options['executable'], 0700);
    file_put_contents($this->work . '/mode', 'clean');
  }

  /**
   * {@inheritdoc}
   */
  protected function tearDown(): void {
    if (isset($this->work)) {
      foreach (glob($this->work . '/*') as $path) {
        unlink($path);
      }
      rmdir($this->work);
    }
    parent::tearDown();
  }

  /**
   * Writes a synthetic daily header with a specific build time.
   */
  private function signatures(int $stamp): void {
    $header = 'ClamAV-VDB:' . gmdate('d M Y H-i O', $stamp) . ':1:1:90:hash:signature:builder:' . $stamp;
    file_put_contents($this->work . '/daily.cld', str_pad($header, 512));
  }

  /**
   * The caller can release each source immediately after handing it over.
   */
  private function add(OnDemandScan $scan, string $bytes): void {
    $path = $this->work . '/-upload with spaces';
    file_put_contents($path, $bytes);
    try {
      $scan->add($path);
    }
    finally {
      unlink($path);
    }
  }

  /**
   * A single process scans both snapshots without receiving upload names.
   */
  public function testBatch(): void {
    $scan = new OnDemandScan($this->options, self::LIMITS);
    $this->assertTrue($scan->ready());
    try {
      $this->add($scan, 'archive');
      $this->add($scan, 'member');
      $scan->finish();
    }
    finally {
      $scan->close();
    }
    $log = file($this->work . '/log');
    $this->assertCount(1, $log);
    [$cwd, $names, $bytes] = json_decode($log[0], TRUE);
    $this->assertSame(['archive', 'member'], $bytes);
    $this->assertStringNotContainsString('upload with spaces', implode(' ', $names));
    $this->assertDirectoryDoesNotExist($cwd);
  }

  /**
   * Modification time alone cannot make old or invalid signatures current.
   */
  public function testReadiness(): void {
    $scan = new OnDemandScan($this->options, self::LIMITS);
    $this->signatures(time() - 4000);
    $this->assertFalse($scan->ready());
    $this->signatures(time() + 600);
    $this->assertFalse($scan->ready());
    file_put_contents($this->work . '/daily.cld', 'unreadable');
    $this->assertFalse($scan->ready());
    $this->signatures(time());
    $this->assertTrue($scan->ready());
    foreach (['executable' => 'clamscan', 'database' => 'private://signatures'] as $key => $value) {
      $invalid = new OnDemandScan([$key => $value] + $this->options, self::LIMITS);
      $this->assertFalse($invalid->ready());
    }
    unlink($this->options['executable']);
    $this->assertFalse($scan->ready());
    $scan->close();
  }

  /**
   * Failed additions cannot turn a partial batch into a successful verdict.
   */
  public function testInvalidSources(): void {
    foreach (['', str_repeat('x', 129), str_repeat('x', 128)] as $bad) {
      $scan = new OnDemandScan($this->options, self::LIMITS);
      try {
        $this->add($scan, 'archive');
        $this->add($scan, 'first');
        $this->add($scan, $bad);
        $this->fail('An empty or oversized member was accepted.');
      }
      catch (\RuntimeException) {
        try {
          $scan->finish();
          $this->fail('A failed batch remained usable.');
        }
        catch (\RuntimeException) {
          $this->assertFileDoesNotExist($this->work . '/log');
        }
      }
      finally {
        $scan->close();
      }
    }
  }

  /**
   * A zero exit alone cannot establish a complete, timely clean verdict.
   */
  public function testRefusals(): void {
    foreach (['found', 'error', 'warning', 'partial', 'changed', 'late'] as $mode) {
      file_put_contents($this->work . '/mode', $mode);
      $scan = new OnDemandScan($this->options, ['@seconds' => 1] + self::LIMITS);
      $this->add($scan, 'archive');
      $this->add($scan, 'member');
      $started = hrtime(TRUE);
      try {
        $scan->finish();
        $this->fail("The scanner accepted a $mode response.");
      }
      catch (\RuntimeException $error) {
        $this->assertStringNotContainsString($this->work, $error->getMessage());
      }
      finally {
        $scan->close();
      }
      $this->assertLessThan(5000000000, hrtime(TRUE) - $started);
      $log = file($this->work . '/log');
      $this->assertDirectoryDoesNotExist(json_decode(end($log), TRUE)[0]);
    }
  }

}

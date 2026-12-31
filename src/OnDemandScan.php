<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

/**
 * Runs one local ClamAV process for a private package and its members.
 *
 * The caller holds the policy's scan slot and calls close() in a finally block.
 */
final class OnDemandScan {

  private const ERROR = 'The package could not be verified by the local scanner.';
  private const MAX_MEMBERS = 1024;

  /**
   * Private directory containing only generated names.
   */
  private ?string $directory = NULL;

  /**
   * Expected digests indexed by generated scanner argument.
   *
   * @var array<string, string>
   */
  private array $digests = [];

  /**
   * Combined size of the expanded members.
   */
  private int $expanded = 0;

  /**
   * A failed or completed batch cannot be reused.
   */
  private bool $closed = FALSE;

  /**
   * Monotonic deadline shared by staging, scanning and verification.
   */
  private readonly int $deadline;

  /**
   * Accepts only trusted server options and resolved Upload Guard limits.
   */
  public function __construct(
    private readonly array $options,
    private readonly array $limits,
  ) {
    $this->deadline = hrtime(TRUE) + $limits['@seconds'] * 1000000000;
  }

  /**
   * Checks local prerequisites without starting a scanner or contacting a host.
   *
   * @phpstan-impure
   */
  public function ready(): bool {
    $executable = $this->options['executable'] ?? NULL;
    $database = $this->options['database'] ?? NULL;
    if ($this->closed || ($this->options['mode'] ?? '') !== 'on_demand'
      || $this->limits['@bytes'] < 1 || $this->limits['@bytes'] > 1073741824
      || DIRECTORY_SEPARATOR !== '/' || !function_exists('proc_open')
      || !function_exists('proc_get_status') || !function_exists('proc_terminate')
      || !function_exists('proc_close') || !$this->workspace()
      || !$this->canonical($executable) || !is_file($executable) || !is_executable($executable)
      || !$this->canonical($database) || !is_dir($database) || !is_readable($database)) {
      return FALSE;
    }
    // Use the database build timestamp, never the host's copy time.
    $found = FALSE;
    foreach (['daily.cvd', 'daily.cld'] as $name) {
      $path = $database . '/' . $name;
      if (is_link($path)) {
        return FALSE;
      }
      if (!file_exists($path)) {
        continue;
      }
      $header = is_file($path) ? @file_get_contents($path, FALSE, NULL, 0, 512) : FALSE;
      if (!$header || strlen($header) !== 512
        || !preg_match('/^ClamAV-VDB:(?:[^:]+:){7}(\d{10})\s*$/D', $header, $match)) {
        return FALSE;
      }
      $age = time() - (int) $match[1];
      if ($age < -300 || $age > $this->limits['@hours'] * 3600) {
        return FALSE;
      }
      $found = TRUE;
    }
    return $found;
  }

  /**
   * Rejects stream wrappers, relative paths and symlink aliases.
   */
  private function canonical(mixed $path): bool {
    return is_string($path) && str_starts_with($path, '/') && !str_contains($path, "\0")
      && realpath($path) === $path && !is_link($path);
  }

  /**
   * Locates temporary storage outside Drupal's web root.
   */
  private function workspace(): ?string {
    $tmp = realpath(sys_get_temp_dir());
    $root = realpath(defined('DRUPAL_ROOT') ? DRUPAL_ROOT : getcwd());
    return $tmp && $root && !str_starts_with($tmp . '/', $root . '/') && is_writable($tmp) ? $tmp : NULL;
  }

  /**
   * Copies a local source before its owner releases the file.
   */
  public function add(string $path): void {
    $input = $output = FALSE;
    try {
      $index = count($this->digests);
      if ($this->closed || $index > self::MAX_MEMBERS || hrtime(TRUE) >= $this->deadline
        || !$this->canonical($path) || !is_file($path)) {
        throw new \RuntimeException(self::ERROR);
      }
      if (!$this->directory) {
        $dir = $this->workspace() . '/upload-guard-' . bin2hex(random_bytes(16));
        if (!$this->ready() || !@mkdir($dir, 0700)) {
          throw new \RuntimeException(self::ERROR);
        }
        $this->directory = $dir;
      }
      $name = 'item-' . $index;
      $copy = $this->directory . '/' . $name;
      $input = @fopen($path, 'rb');
      $output = @fopen($copy, 'xb');
      $budget = $this->limits['@bytes'] - $this->expanded;
      $size = $input && $output ? stream_copy_to_stream($input, $output, $budget + 1) : FALSE;
      if (!$size || $size > $budget || !fflush($output) || !chmod($copy, 0400)
        || !($digest = hash_file('sha256', $copy)) || !hash_equals($digest, hash_file('sha256', $path))) {
        throw new \RuntimeException(self::ERROR);
      }
      $this->digests[$name] = $digest;
      if ($index > 0) {
        $this->expanded += $size;
      }
    }
    catch (\Throwable) {
      $this->closed = TRUE;
      throw new \RuntimeException(self::ERROR);
    }
    finally {
      if (is_resource($input)) {
        fclose($input);
      }
      if (is_resource($output)) {
        fclose($output);
      }
    }
  }

  /**
   * Requires a complete clean report for the exact bytes submitted.
   */
  public function finish(): void {
    try {
      if (!$this->directory || !$this->digests || !$this->ready() || hrtime(TRUE) >= $this->deadline) {
        throw new \RuntimeException(self::ERROR);
      }
      $names = array_keys($this->digests);
      $report = $this->run([
        $this->options['executable'],
        '--database=' . $this->options['database'],
        '--tempdir=' . $this->directory,
        '--no-summary',
        '--alert-exceeds-max=yes',
        '--alert-encrypted=yes',
        '--follow-file-symlinks=0',
        '--max-filesize=' . $this->limits['@bytes'],
        '--max-scansize=' . ($this->limits['@bytes'] * 2),
        '--max-scantime=120000',
        '--max-files=' . (self::MAX_MEMBERS + 1),
        '--',
        ...$names,
      ]);
      if ($report !== implode(": OK\n", $names) . ": OK\n" || !$this->ready()) {
        throw new \RuntimeException(self::ERROR);
      }
      foreach ($this->digests as $name => $digest) {
        $path = $this->directory . '/' . $name;
        if (!$this->canonical($path) || !is_file($path) || !hash_equals($digest, hash_file('sha256', $path))
          || hrtime(TRUE) >= $this->deadline) {
          throw new \RuntimeException(self::ERROR);
        }
      }
    }
    catch (\Throwable) {
      throw new \RuntimeException(self::ERROR);
    }
    finally {
      $this->closed = TRUE;
    }
  }

  /**
   * Uses an argument array, a clean environment and bounded, private output.
   */
  private function run(array $command): string {
    $process = @proc_open($command, [
      0 => ['file', '/dev/null', 'r'],
      1 => ['pipe', 'w'],
      2 => ['pipe', 'w'],
    ], $pipes, $this->directory, ['LC_ALL' => 'C', 'PATH' => '/usr/bin:/bin']);
    if (!is_resource($process)) {
      throw new \RuntimeException(self::ERROR);
    }
    try {
      if (!stream_set_blocking($pipes[1], FALSE) || !stream_set_blocking($pipes[2], FALSE)) {
        throw new \RuntimeException(self::ERROR);
      }
      $report = '';
      do {
        $status = proc_get_status($process);
        $chunk = stream_get_contents($pipes[1], 32768);
        if ($chunk === FALSE || stream_get_contents($pipes[2], 1) !== ''
          || strlen($report) + strlen($chunk) > 32768 || hrtime(TRUE) >= $this->deadline) {
          throw new \RuntimeException(self::ERROR);
        }
        $report .= $chunk;
        if (!$status['running']) {
          if ($status['exitcode'] !== 0) {
            throw new \RuntimeException(self::ERROR);
          }
          return $report;
        }
        usleep(10000);
      } while (TRUE);
    }
    finally {
      if ($status['running'] ?? TRUE) {
        proc_terminate($process, 9);
      }
      fclose($pipes[1]);
      fclose($pipes[2]);
      proc_close($process);
    }
  }

  /**
   * Removes staged files and any scratch files left after a timeout.
   */
  public function close(): void {
    $this->closed = TRUE;
    if ($this->directory) {
      $files = new \RecursiveDirectoryIterator($this->directory, \FilesystemIterator::SKIP_DOTS);
      foreach (new \RecursiveIteratorIterator($files, \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
        if (!$file->isLink() && $file->isDir()) {
          rmdir($file->getPathname());
        }
        else {
          unlink($file->getPathname());
        }
      }
      rmdir($this->directory);
      $this->directory = NULL;
    }
  }

}

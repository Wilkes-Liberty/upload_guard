<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

use Drupal\clamav\Config;
use Drupal\clamav\Scanner;
use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Site\Settings;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\file\FileInterface;

/**
 * Adds admission, freshness and byte integrity checks to contrib ClamAV.
 */
final class UploadPolicy {

  use StringTranslationTrait;

  /**
   * Constructs the upload policy.
   */
  public function __construct(
    private readonly Scanner $scanner,
    private readonly Config $config,
    private readonly Settings $settings,
    private readonly LockBackendInterface $lock,
    private readonly TimeInterface $time,
    private readonly FileSystemInterface $fileSystem,
    private readonly string $settingsKey = 'upload_guard',
  ) {}

  /**
   * Returns server-owned policy settings; no permission bypasses these checks.
   */
  private function setting(string $name, int $default = 0): int {
    return (int) ($this->settings->get($this->settingsKey, [])[$name] ?? $default);
  }

  /**
   * Returns bounded limits for status reporting and enforcement.
   */
  public function limits(): array {
    return [
      '@bytes' => $this->setting('maximum_bytes'),
      '@hours' => max(1, min(168, $this->setting('signature_max_age_hours', 48))),
      '@seconds' => max(1, min(110, $this->setting('maximum_seconds', 60))),
      '@slots' => max(1, min(4, $this->setting('max_concurrent_scans', 2))),
    ];
  }

  /**
   * Reports whether the scanner and its signature database satisfy policy.
   */
  public function ready(): bool {
    try {
      $daemonModes = [Config::MODE_DAEMON, Config::MODE_UNIX_SOCKET];
      if (!$this->scanner->isEnabled() || $this->scanner->allowUncheckedFiles() || !in_array($this->config->scan_mode(), $daemonModes, TRUE)) {
        return FALSE;
      }
      $maximum = $this->setting('maximum_bytes');
      if ($maximum < 1 || $maximum > 1024 * 1024 * 1024) {
        return FALSE;
      }
      $version = $this->scanner->version();
      if (!preg_match('~^ClamAV\s+[^/\s]+/\d+/(.+)$~D', trim($version), $matches)) {
        return FALSE;
      }
      // Run the daemon in UTC: its VERSION response does not contain a zone.
      $date = \DateTimeImmutable::createFromFormat('!D M j H:i:s Y', $matches[1], new \DateTimeZone('UTC'));
      $errors = \DateTimeImmutable::getLastErrors();
      if (!$date || ($errors && ($errors['warning_count'] || $errors['error_count']))) {
        return FALSE;
      }
      // PHP can silently advance a date to match an inconsistent weekday.
      // Compare the parsed value with the daemon's space- or zero-padded day.
      $stamp = preg_replace('/ +/', ' ', $matches[1]);
      if ($stamp !== $date->format('D M j H:i:s Y') && $stamp !== $date->format('D M d H:i:s Y')) {
        return FALSE;
      }
      $age = $this->time->getCurrentTime() - $date->getTimestamp();
      return $age >= -300 && $age <= $this->limits()['@hours'] * 3600;
    }
    catch (\Throwable) {
      return FALSE;
    }
  }

  /**
   * Scans a local file. Only NULL means that inspection succeeded.
   *
   * The optional callback receives the read-only snapshot path and SHA-256
   * digest while the snapshot still exists. Throw to reject the file.
   */
  public function inspect(FileInterface $file, ?\Closure $onClean = NULL): ?string {
    $started = hrtime(TRUE);
    $limits = $this->limits();
    $slot = NULL;
    for ($index = 0; $index < $limits['@slots']; $index++) {
      $candidate = 'upload_guard.slot.' . $index;
      if ($this->lock->acquire($candidate, 120)) {
        $slot = $candidate;
        break;
      }
    }
    if ($slot === NULL) {
      return (string) $this->t('File uploads are busy. Try again in a moment.');
    }
    $quarantine = FALSE;
    $input = FALSE;
    $output = FALSE;
    try {
      if (!$this->ready()) {
        return (string) $this->t('File uploads are temporarily unavailable. Try again later.');
      }
      // Core supplies a local PHP upload or temporary:// file before its move
      // to public/private storage. Never fetch remote objects.
      $uri = (string) $file->getFileUri();
      if ($uri === '' || str_contains($uri, "\0") || (str_contains($uri, '://') && !str_starts_with($uri, 'temporary://'))) {
        return (string) $this->t('The incoming file is not available for inspection.');
      }
      $path = $this->fileSystem->realpath($uri);
      if (!$path || is_link($uri) || !is_file($path)) {
        return (string) $this->t('The incoming file is not available for inspection.');
      }
      $maximum = $this->setting('maximum_bytes');
      $input = fopen($path, 'rb');
      $quarantine = tempnam(sys_get_temp_dir(), 'upload-guard-');
      if (!$input || !$quarantine || !chmod($quarantine, 0600) || str_starts_with($quarantine, DRUPAL_ROOT . DIRECTORY_SEPARATOR)) {
        throw new \RuntimeException('Local quarantine unavailable.');
      }
      $output = fopen($quarantine, 'wb');
      if (!$output) {
        throw new \RuntimeException('Local quarantine unavailable.');
      }
      $size = stream_copy_to_stream($input, $output, $maximum + 1);
      fclose($output);
      $output = FALSE;
      fclose($input);
      $input = FALSE;
      if (!$size || $size > $maximum) {
        return (string) $this->t('The file is empty or exceeds the upload scanning limit.');
      }
      $digest = hash_file('sha256', $quarantine);
      if (!$digest || !chmod($quarantine, 0400)) {
        throw new \RuntimeException('Local quarantine unavailable.');
      }
      $copy = clone $file;
      $copy->setFileUri($quarantine);
      $copy->setFilename('upload.bin');
      $copy->setSize($size);
      // Call the contrib scanner directly. Scheme exclusions and hook-based
      // scannability exemptions cannot skip required validation.
      if ($this->scanner->scan($copy) !== Scanner::FILE_IS_CLEAN) {
        return (string) $this->t('The file did not pass malware scanning and cannot be uploaded.');
      }
      // Reopen by path so a replaced source inode cannot inherit the verdict.
      clearstatcache(TRUE, $path);
      $input = !is_link($uri) && $this->fileSystem->realpath($uri) === $path && !is_link($path) && is_file($path) ? fopen($path, 'rb') : FALSE;
      if (!$input) {
        throw new \RuntimeException('Upload changed during scanning.');
      }
      $hash = hash_init('sha256');
      $verified = hash_update_stream($hash, $input, $maximum + 1);
      if ($verified !== $size || !hash_equals($digest, hash_final($hash)) || !hash_equals($digest, hash_file('sha256', $quarantine))) {
        return (string) $this->t('The file changed during inspection. Upload it again.');
      }
      // Reject late results even when the transport eventually succeeds.
      // The daemon and the socket must enforce blocking operation timeouts.
      if (hrtime(TRUE) - $started > $limits['@seconds'] * 1_000_000_000) {
        return (string) $this->t('The file inspection took too long. Try again later.');
      }
      if ($onClean) {
        $onClean($quarantine, $digest);
      }
      return NULL;
    }
    catch (\Throwable) {
      return (string) $this->t('The file could not be inspected. Try again later.');
    }
    finally {
      if (is_resource($input)) {
        fclose($input);
      }
      if (is_resource($output)) {
        fclose($output);
      }
      if ($quarantine) {
        unlink($quarantine);
      }
      $this->lock->release($slot);
    }
  }

}

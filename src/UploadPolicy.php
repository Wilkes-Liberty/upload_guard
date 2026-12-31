<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Site\Settings;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\file\FileInterface;

/**
 * Adds admission, freshness and byte integrity checks to local file validation.
 */
final class UploadPolicy {

  use StringTranslationTrait;

  /**
   * Scanner selection for a single package consumer.
   */
  private ?array $selection = NULL;

  /**
   * Uses a server-provided scanner list without changing the shared policy.
   */
  public function forScanners(?array $selection): self {
    $copy = clone $this;
    $copy->selection = $selection;
    return $copy;
  }

  /**
   * Constructs the upload policy.
   */
  public function __construct(
    private readonly ScannerPool $pool,
    private readonly Settings $settings,
    private readonly LockBackendInterface $lock,
    private readonly FileSystemInterface $fileSystem,
    private readonly string $settingsKey = 'upload_guard',
    private readonly ?ConfigFactoryInterface $configFactory = NULL,
  ) {}

  /**
   * Checks whether a server setting or configuration override owns a limit.
   */
  public function isLocked(string $name): bool {
    $settings = $this->settings->get($this->settingsKey, []);
    return !is_array($settings) || array_key_exists($name, $settings)
      || $this->configFactory?->get('upload_guard.settings')->hasOverrides($name);
  }

  /**
   * Only an explicit choice can narrow automatic file validation.
   */
  public function scanScope(): string {
    $settings = $this->settings->get($this->settingsKey, []);
    if (!is_array($settings)) {
      return 'all';
    }
    $scope = array_key_exists('scan_scope', $settings)
      ? $settings['scan_scope']
      : $this->configFactory?->get('upload_guard.settings')->get('scan_scope');
    return $scope === 'integrations' ? 'integrations' : 'all';
  }

  /**
   * Resolves each limit independently, giving server settings priority.
   */
  private function setting(string $name, int $default = 0): int {
    $settings = $this->settings->get($this->settingsKey, []);
    if (!is_array($settings)) {
      return 0;
    }
    $value = array_key_exists($name, $settings)
      ? $settings[$name]
      : ($this->configFactory?->get('upload_guard.settings')->get($name) ?? $default);
    // A malformed byte ceiling must never silently enable file uploads.
    return is_int($value) || (is_string($value) && ctype_digit($value)) ? (int) $value : 0;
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
    return !array_diff($this->health(), ['ready']);
  }

  /**
   * Explains scanner availability and mandatory size settings.
   */
  public function health(): array {
    $limits = $this->limits();
    if ($limits['@bytes'] < 1 || $limits['@bytes'] > 1024 * 1024 * 1024) {
      return ['configuration' => 'invalid_byte_limit'];
    }
    return $this->pool->health($limits['@hours'], $this->selection);
  }

  /**
   * Scans a local file. Only NULL means that inspection succeeded.
   *
   * The optional callback receives the read-only snapshot path and SHA-256
   * digest while the snapshot still exists. Throw to reject the file.
   */
  public function inspect(FileInterface $file, ?\Closure $onClean = NULL): ?string {
    return $this->examine($file, $onClean)['message'];
  }

  /**
   * Scans a local file and returns a machine verdict with digest.
   *
   * A scanner outage is unchecked. Only an explicit clean scan is clean.
   *
   * @return array{message: ?string, verdict: string, digest: ?string, retry: bool}
   *   Message for upload validation, verdict for reporting, SHA-256 digest,
   *   and whether the caller should retry instead of storing the verdict.
   */
  public function examine(FileInterface $file, ?\Closure $onClean = NULL): array {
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
      return $this->result('unchecked', (string) $this->t('File uploads are busy. Try again in a moment.'), NULL, TRUE);
    }
    $quarantine = FALSE;
    $input = FALSE;
    $output = FALSE;
    try {
      $checks = $this->health();
      if (array_diff($checks, ['ready'])) {
        return $this->result('unchecked', (string) $this->t('File uploads are temporarily unavailable. Try again later.'));
      }
      // Core supplies a local PHP upload or temporary:// file before its move
      // to public/private storage. Never fetch remote objects.
      $uri = (string) $file->getFileUri();
      if ($uri === '' || str_contains($uri, "\0") || (str_contains($uri, '://') && !str_starts_with($uri, 'temporary://'))) {
        return $this->result('unchecked', (string) $this->t('The selected file is unavailable. Choose it again and retry the upload.'));
      }
      $path = $this->fileSystem->realpath($uri);
      if (!$path || is_link($uri) || !is_file($path)) {
        return $this->result('unchecked', (string) $this->t('The selected file is unavailable. Choose it again and retry the upload.'));
      }
      $maximum = $limits['@bytes'];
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
        return $this->result('rejected', (string) $this->t('Select a nonempty file no larger than @limit bytes. If you need a larger file, contact the site administrator.', ['@limit' => number_format($maximum)]));
      }
      $digest = hash_file('sha256', $quarantine);
      if (!$digest || !chmod($quarantine, 0400)) {
        throw new \RuntimeException('Local quarantine unavailable.');
      }
      $copy = clone $file;
      $copy->setFileUri($quarantine);
      $copy->setFilename('upload.bin');
      $copy->setSize($size);
      // Check the same snapshot between engines. A provider cannot alter the
      // copy or its metadata for a later provider.
      foreach (array_keys($checks) as $id) {
        if (hrtime(TRUE) - $started > $limits['@seconds'] * 1_000_000_000) {
          return $this->result('unchecked', (string) $this->t('The file inspection took too long. Try again later.'), $digest);
        }
        $scan = $this->pool->verdict($id, clone $copy);
        $current = hash_file('sha256', $quarantine);
        if ($scan !== 'clean' || !is_string($current) || !hash_equals($digest, $current)) {
          $verdict = $scan === 'infected' || !is_string($current) || !hash_equals($digest, $current) ? 'rejected' : 'unchecked';
          return $this->result($verdict, $this->refusal($scan), $digest);
        }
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
        return $this->result('unchecked', (string) $this->t('The file changed during inspection. Upload it again.'), $digest);
      }
      // Reject late results even when the transport eventually succeeds.
      // The daemon and the socket must enforce blocking operation timeouts.
      if (hrtime(TRUE) - $started > $limits['@seconds'] * 1_000_000_000) {
        return $this->result('unchecked', (string) $this->t('The file inspection took too long. Try again later.'), $digest);
      }
      if ($onClean) {
        $onClean($quarantine, $digest);
      }
      return $this->result('clean', NULL, $digest);
    }
    catch (\Throwable) {
      return $this->result('unchecked', (string) $this->t('The file could not be inspected. Try again later.'));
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

  /**
   * Returns the user-facing refusal for a non-clean scanner verdict.
   */
  private function refusal(string $verdict): string {
    return match ($verdict) {
      'unavailable' => (string) $this->t('The security scanner is temporarily unavailable, please try again later.'),
      default => (string) $this->t('The file did not pass the security check. Choose a different file or contact the site administrator for help.'),
    };
  }

  /**
   * Builds a structured inspection result.
   *
   * @return array{message: ?string, verdict: string, digest: ?string, retry: bool}
   *   Upload message, machine verdict, digest, and retry flag.
   */
  private function result(string $verdict, ?string $message, ?string $digest = NULL, bool $retry = FALSE): array {
    switch ($verdict) {
      case 'clean':
      case 'rejected':
      case 'unchecked':
        break;

      default:
        throw new \InvalidArgumentException();
    }
    return [
      'message' => $message,
      'verdict' => $verdict,
      'digest' => $digest,
      'retry' => $retry,
    ];
  }

}

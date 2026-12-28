<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

use Drupal\antivirus_core\Collection\ScannersListInterface;
use Drupal\antivirus_core\ScanOutcome;
use Drupal\clamav\Config;
use Drupal\clamav\Scanner;
use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Site\Settings;
use Drupal\file\FileInterface;

/**
 * Resolves the server's required scanners. Every selected engine must pass.
 */
final class ScannerPool {

  /**
   * Constructs the scanner integrations.
   */
  public function __construct(
    private readonly ?Scanner $scanner,
    private readonly ?Config $config,
    private readonly ?ScannersListInterface $registry,
    private readonly TimeInterface $time,
    private readonly string $settingsKey,
  ) {}

  /**
   * Returns safe diagnostic codes without paths, responses or credentials.
   */
  public function health(int $hours): array {
    $ids = Settings::get($this->settingsKey, [])['scanners'] ?? ['clamav'];
    if (!is_array($ids) || !$ids || !array_is_list($ids)) {
      return ['configuration' => 'invalid_selection'];
    }
    $checks = [];
    foreach ($ids as $id) {
      if (!is_string($id) || !preg_match('/^(clamav|antivirus:[a-z0-9_]+)$/D', $id) || isset($checks[$id])) {
        return ['configuration' => 'invalid_selection'];
      }
      try {
        if ($id === 'clamav') {
          $checks[$id] = $this->clamavHealth($hours);
          continue;
        }
        $key = substr($id, 10);
        $entity = $this->registry[$key] ?? NULL;
        $checks[$id] = match (TRUE) {
          !$entity => 'missing',
          !$entity->status() => 'disabled',
          !$entity->scanner()->isAvailable() => 'unavailable',
          default => 'ready',
        };
      }
      catch (\Throwable) {
        $checks[$id] = 'unavailable';
      }
    }
    return $checks;
  }

  /**
   * Requires an explicit clean result from one previously checked scanner.
   */
  public function clean(string $id, FileInterface $file): bool {
    return $this->outcome($id, $file) === 'clean';
  }

  /**
   * Returns clean, infected or unchecked for one previously checked scanner.
   *
   * An outage, unknown result or missing engine is unchecked, never clean.
   */
  public function outcome(string $id, FileInterface $file): string {
    if ($id === 'clamav') {
      if (!$this->scanner) {
        return 'unchecked';
      }
      $result = $this->scanner->scan($file);
      return match ($result) {
        Scanner::FILE_IS_CLEAN => 'clean',
        Scanner::FILE_IS_INFECTED => 'infected',
        default => 'unchecked',
      };
    }
    $entity = $this->registry[substr($id, 10)] ?? NULL;
    if (!$entity || !$entity->status()) {
      return 'unchecked';
    }
    $outcome = $entity->scan($file)->getOutcome();
    return match ($outcome) {
      ScanOutcome::CLEAN => 'clean',
      ScanOutcome::INFECTED => 'infected',
      default => 'unchecked',
    };
  }

  /**
   * Returns a scanner signature token without paths or file contents.
   */
  public function signature(): string {
    $ids = Settings::get($this->settingsKey, [])['scanners'] ?? ['clamav'];
    if (!is_array($ids) || !$ids) {
      return 'none';
    }
    $parts = [];
    foreach ($ids as $id) {
      if (!is_string($id) || $id === '') {
        continue;
      }
      if ($id === 'clamav') {
        try {
          $version = $this->scanner?->version();
        }
        catch (\Throwable) {
          $version = NULL;
        }
        $normalized = is_string($version) ? trim(preg_replace('/\s+/', ' ', $version) ?? '') : '';
        $parts[] = $normalized !== '' && preg_match('~^ClamAV\s+\S+/\d+/.+$~D', $normalized)
          ? $normalized
          : 'clamav';
        continue;
      }
      $parts[] = $id;
    }
    return $parts ? implode('|', $parts) : 'none';
  }

  /**
   * Checks the daemon policy and UTC signature date.
   */
  private function clamavHealth(int $hours): string {
    if (!$this->scanner || !$this->config) {
      return 'missing';
    }
    if (!$this->scanner->isEnabled()) {
      return 'disabled';
    }
    if ($this->scanner->allowUncheckedFiles()) {
      return 'allows_unchecked';
    }
    if (!in_array($this->config->scan_mode(), [Config::MODE_DAEMON, Config::MODE_UNIX_SOCKET], TRUE)) {
      return 'unsupported_transport';
    }
    $age = $this->signatureAge($hours);
    return $age ?? 'invalid_signature_date';
  }

  /**
   * Reads signature freshness from VERSION or a configured CVD directory.
   *
   * Debian and Ubuntu disable the VERSION command by default. Operators can
   * point clamav_database_directory at the local CVD files instead.
   */
  private function signatureAge(int $hours): ?string {
    $version = $this->scanner->version();
    $stamp = $this->parseVersionDate($version);
    if ($stamp === NULL && $this->versionCommandUnavailable($version)) {
      $stamp = $this->parseCvdDate();
    }
    if ($stamp === NULL) {
      return NULL;
    }
    $age = $this->time->getCurrentTime() - $stamp;
    return match (TRUE) {
      $age < -300 => 'future_signatures',
      $age > $hours * 3600 => 'stale_signatures',
      default => 'ready',
    };
  }

  /**
   * Reports whether the daemon refused or omitted the VERSION command.
   */
  private function versionCommandUnavailable(mixed $version): bool {
    if (!is_string($version) || trim($version) === '') {
      return TRUE;
    }
    return (bool) preg_match('/COMMAND UNAVAILABLE/i', $version);
  }

  /**
   * Parses a UTC date from a ClamAV VERSION reply.
   */
  private function parseVersionDate(?string $version): ?int {
    if ($version === NULL || !preg_match('~^ClamAV\s+[^/\s]+/\d+/(.+)$~D', trim($version), $matches)) {
      return NULL;
    }
    // Run the daemon in UTC: its VERSION response does not contain a zone.
    $date = \DateTimeImmutable::createFromFormat('!D M j H:i:s Y', $matches[1], new \DateTimeZone('UTC'));
    $errors = \DateTimeImmutable::getLastErrors();
    if (!$date || ($errors && ($errors['warning_count'] || $errors['error_count']))) {
      return NULL;
    }
    // PHP can silently advance a date to match an inconsistent weekday.
    // Compare the parsed value with the daemon's space- or zero-padded day.
    $stamp = preg_replace('/ +/', ' ', $matches[1]);
    if ($stamp !== $date->format('D M j H:i:s Y') && $stamp !== $date->format('D M d H:i:s Y')) {
      return NULL;
    }
    return $date->getTimestamp();
  }

  /**
   * Reads the newest configured daily or main CVD header.
   *
   * Does not follow a symlink for the database directory.
   */
  private function parseCvdDate(): ?int {
    $dir = Settings::get($this->settingsKey, [])['clamav_database_directory'] ?? NULL;
    if (!is_string($dir) || $dir === '' || is_link($dir)) {
      return NULL;
    }
    $root = realpath($dir);
    if ($root === FALSE || !is_dir($root) || !is_readable($root)) {
      return NULL;
    }
    foreach (['daily.cvd', 'daily.cld', 'main.cvd', 'main.cld'] as $name) {
      $path = $root . DIRECTORY_SEPARATOR . $name;
      if (is_link($path) || !is_file($path) || !is_readable($path) || realpath($path) !== $path) {
        continue;
      }
      $header = file_get_contents($path, FALSE, NULL, 0, 512);
      if (!is_string($header) || !preg_match('/^ClamAV-VDB:(\d{1,2} [A-Za-z]{3} \d{4} \d{2}-\d{2} [+-]\d{4}):/', $header, $matches)) {
        continue;
      }
      foreach (['j M Y H-i O', 'd M Y H-i O'] as $format) {
        $date = \DateTimeImmutable::createFromFormat('!' . $format, $matches[1]);
        $errors = \DateTimeImmutable::getLastErrors();
        if ($date && !($errors && ($errors['warning_count'] || $errors['error_count']))) {
          return $date->getTimestamp();
        }
      }
    }
    return NULL;
  }

}

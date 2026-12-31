<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Site\Settings;
use Drupal\file\Entity\File;

/**
 * Checks immutable archive snapshots for explicitly configured integrations.
 */
final class PackagePolicy {

  /**
   * Constructs the package policy.
   */
  public function __construct(
    private readonly UploadPolicy $policy,
    private readonly TimeInterface $time,
    private readonly LockBackendInterface $lock,
    private readonly string $settingsKey = 'upload_guard',
  ) {}

  /**
   * Checks a trusted deployment's independent review records before use.
   *
   * The operator controls this list outside Drupal. Never populate it from
   * the upload, a form field or a manifest supplied by the uploader.
   */
  public static function validApprovals(mixed $approvals, int $now): bool {
    if (!is_array($approvals) || !array_is_list($approvals) || !$approvals || count($approvals) > 16) {
      return FALSE;
    }
    $seen = [];
    foreach ($approvals as $entry) {
      if (!is_array($entry) || count($entry) !== 6 || ($entry['verdict'] ?? NULL) !== 'clean'
        || !is_string($entry['sha256'] ?? NULL) || !preg_match('/^[a-f0-9]{64}$/D', $entry['sha256'])
        || isset($seen[$entry['sha256']])
        || !is_int($entry['scanned_at'] ?? NULL) || $entry['scanned_at'] < 1 || $entry['scanned_at'] > $now
        || !is_int($entry['expires_at'] ?? NULL) || $entry['expires_at'] <= $now
        || $entry['expires_at'] - $entry['scanned_at'] > 90 * 86400) {
        return FALSE;
      }
      foreach (['reviewer', 'evidence'] as $field) {
        if (!is_string($entry[$field] ?? NULL) || trim($entry[$field]) !== $entry[$field]
          || !preg_match('/^[ -~]{1,120}$/D', $entry[$field])) {
          return FALSE;
        }
      }
      $seen[$entry['sha256']] = TRUE;
    }
    return TRUE;
  }

  /**
   * Lists only policy identifiers and readiness, never sensitive evidence.
   */
  public function report(): array {
    $options = Settings::get($this->settingsKey, []);
    if (!is_array($options) || !array_key_exists('package_policies', $options)) {
      return [];
    }
    $entries = $options['package_policies'];
    if (!is_array($entries) || !$entries) {
      return ['configuration' => ['mode' => 'invalid', 'ready' => FALSE]];
    }
    $output = [];
    foreach (array_keys($entries) as $scope) {
      if (!is_string($scope) || !preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $scope)) {
        return ['configuration' => ['mode' => 'invalid', 'ready' => FALSE]];
      }
      $output[$scope] = $this->status($scope);
      if ($output[$scope]['mode'] === 'approved' && $output[$scope]['ready']) {
        $output[$scope]['renew_by'] = min(array_column($entries[$scope]['approvals'], 'expires_at'));
      }
    }
    return $output;
  }

  /**
   * Resolves a server-selected mode. Invalid choices never select a fallback.
   */
  private function options(string $scope): array {
    $invalid = ['mode' => 'invalid'];
    $settings = Settings::get($this->settingsKey, []);
    if (!is_array($settings) || !preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $scope)) {
      return $invalid;
    }
    if (!array_key_exists('package_policies', $settings)) {
      return ['mode' => 'live'];
    }
    $bindings = $settings['package_policies'];
    if (!is_array($bindings) || !$bindings || $this->policy->scanScope() !== 'integrations') {
      return $invalid;
    }
    if (!array_key_exists($scope, $bindings)) {
      return ['mode' => 'live'];
    }
    $entry = $bindings[$scope];
    if (!is_array($entry)) {
      return $invalid;
    }
    $keys = match ($entry['mode'] ?? NULL) {
      'live' => ['mode', 'scanners'],
      'approved' => ['mode', 'approvals'],
      'on_demand' => ['mode', 'executable', 'database'],
      default => [],
    };
    if (!$keys || array_diff(array_keys($entry), $keys) || array_diff($keys, array_keys($entry))) {
      return $invalid;
    }
    if ($entry['mode'] === 'live' && (!is_array($entry['scanners']) || !$entry['scanners'])) {
      return $invalid;
    }
    if ($entry['mode'] === 'on_demand' && (!is_string($entry['executable']) || !is_string($entry['database']))) {
      return $invalid;
    }
    return $entry;
  }

  /**
   * Returns the effective mode and readiness without starting a scan.
   */
  public function status(string $scope): array {
    $options = $this->options($scope);
    $limits = $this->policy->limits();
    $mode = $options['mode'];
    try {
      $ready = $limits['@bytes'] > 0 && $limits['@bytes'] <= 1073741824 && match ($mode) {
        'approved' => self::validApprovals($options['approvals'], $this->time->getCurrentTime()),
        'on_demand' => (new OnDemandScan($options, $limits))->ready(),
        'live' => $this->policy->forScanners($options['scanners'] ?? NULL)->ready(),
        default => FALSE,
      };
    }
    catch (\Throwable) {
      $ready = FALSE;
    }
    return ['mode' => $mode, 'ready' => $ready];
  }

  /**
   * Inspects an archive and returns the trusted reader's verified record.
   *
   * The reader must submit the immutable archive first, then every nonempty
   * member from that same archive. It must check the bytes after each call,
   * return the archive SHA-256 as digest and defer publication until return.
   */
  public function inspect(string $scope, callable $inspect): array {
    $options = $this->options($scope);
    if (!$this->status($scope)['ready']) {
      throw new \RuntimeException('Package checks are unavailable. Ask an administrator to review the import policy.');
    }
    $mode = $options['mode'];
    $policy = $this->policy->forScanners($options['scanners'] ?? NULL);
    $limits = $policy->limits();
    $batch = NULL;
    $slot = NULL;
    $digest = NULL;
    $deadline = hrtime(TRUE) + 120000000000;
    try {
      if ($mode === 'on_demand') {
        $batch = new OnDemandScan($options, $limits);
        for ($index = 0; $index < $limits['@slots']; $index++) {
          $candidate = 'upload_guard.slot.' . $index;
          if ($this->lock->acquire($candidate, 125)) {
            $slot = $candidate;
            break;
          }
        }
        if ($slot === NULL) {
          throw new \RuntimeException('Package checks are busy. Try again in a moment.');
        }
        $deadline = hrtime(TRUE) + $limits['@seconds'] * 1000000000;
      }
      $check = static function (string $path) use (&$digest, $mode, $options, $limits, $policy, $batch, $deadline): void {
        if (hrtime(TRUE) > $deadline || !str_starts_with($path, DIRECTORY_SEPARATOR) || is_link($path)
          || !is_file($path) || !($size = filesize($path)) || $size > $limits['@bytes']) {
          throw new \RuntimeException('Check the package size and try again.');
        }
        if ($digest === NULL) {
          $digest = hash_file('sha256', $path);
          if (!$digest || ($mode === 'approved' && !in_array($digest, array_column($options['approvals'], 'sha256'), TRUE))) {
            throw new \RuntimeException('Choose the exact ZIP that was independently scanned and approved for this site.');
          }
        }
        if ($batch) {
          $batch->add($path);
        }
        elseif ($mode === 'live' && $policy->inspect(File::create(['uri' => $path, 'filesize' => $size])) !== NULL) {
          throw new \RuntimeException('The package did not pass inspection. Check the file and scanner status.');
        }
      };
      $result = $inspect($check);
      if (!$digest || !is_array($result) || ($result['digest'] ?? NULL) !== $digest || hrtime(TRUE) > $deadline) {
        throw new \RuntimeException('The package could not be verified. Review the original file.');
      }
      $batch?->finish();
      if (hrtime(TRUE) > $deadline || $options !== $this->options($scope)
        || ($mode === 'approved' && !self::validApprovals($options['approvals'], $this->time->getCurrentTime()))) {
        throw new \RuntimeException('The import timed out or its approval changed. Review the package again.');
      }
      return $result;
    }
    finally {
      if ($batch) {
        $batch->close();
      }
      if ($slot !== NULL) {
        $this->lock->release($slot);
      }
    }
  }

}

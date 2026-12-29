<?php

declare(strict_types=1);

namespace Drupal\upload_guard\Event;

use Symfony\Contracts\EventDispatcher\Event;

/**
 * Describes one package, storage or quarantine decision without file contents.
 */
final class GuardDecisionEvent extends Event {

  public const PACKAGE = 'package';
  public const STORAGE = 'storage';
  public const QUARANTINE = 'quarantine';

  public const ACCEPTED = 'accepted';
  public const REFUSED = 'refused';
  public const APPROVED = 'approved';
  public const WITHHELD = 'withheld';

  /**
   * Constructs the decision event.
   */
  public function __construct(
    public readonly string $kind,
    public readonly string $verdict,
    public readonly string $policy,
    public readonly string $scheme,
    public readonly string $sizeBucket,
    public readonly ?string $entityType = NULL,
    public readonly ?string $entityId = NULL,
  ) {}

  /**
   * Returns a storage scheme name without a path.
   */
  public static function schemeOf(string $uri): string {
    return preg_match('/^([a-z][a-z0-9+.-]*):\/\//D', $uri, $parts) ? $parts[1] : 'unknown';
  }

  /**
   * Returns a coarse size bucket so exact lengths are not recorded.
   */
  public static function bucket(?int $bytes): string {
    if ($bytes === NULL || $bytes < 1) {
      return 'unknown';
    }
    return match (TRUE) {
      $bytes <= 16384 => 'le_16k',
      $bytes <= 1048576 => 'le_1m',
      $bytes <= 8388608 => 'le_8m',
      $bytes <= 33554432 => 'le_32m',
      default => 'gt_32m',
    };
  }

}

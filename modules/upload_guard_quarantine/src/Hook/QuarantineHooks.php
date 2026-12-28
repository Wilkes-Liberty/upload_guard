<?php

declare(strict_types=1);

namespace Drupal\upload_guard_quarantine\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\upload_guard_quarantine\Quarantine;

/**
 * Converts procedural hooks while remaining callable on Drupal 10.3.
 */
final class QuarantineHooks {

  /**
   * Constructs the hook implementations.
   */
  public function __construct(private readonly Quarantine $intake) {}

  /**
   * Implements hook_cron().
   */
  #[Hook('cron')]
  public function cron(): void {
    $this->intake->expire();
  }

}

<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

/**
 * Identifies an unsupported relative member after path validation.
 */
final class UnsupportedMemberException extends \RuntimeException {

  /**
   * Constructs the exception without exposing the staging location.
   */
  public function __construct(public readonly string $member) {
    parent::__construct('Include only model resources or shapefile components.');
  }

}

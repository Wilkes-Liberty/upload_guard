<?php

declare(strict_types=1);

namespace Drupal\upload_guard\Drush\Commands;

use Drupal\upload_guard\Status;
use Drush\Attributes as CLI;
use Drush\Commands\AutowireTrait;
use Drush\Commands\DrushCommands;

/**
 * Provides read-only readiness checks for deployment automation.
 */
final class UploadGuardCommands extends DrushCommands {

  use AutowireTrait;

  /**
   * Constructs the commands.
   */
  public function __construct(private readonly Status $reader) {
    parent::__construct();
  }

  /**
   * Print scanner and validation readiness as JSON and fail if unavailable.
   */
  #[CLI\Command(name: 'upload-guard:status')]
  public function status(): int {
    $report = $this->reader->report();
    $this->output()->writeln(json_encode($report, JSON_THROW_ON_ERROR));
    return $report['ready'] ? self::EXIT_SUCCESS : self::EXIT_FAILURE;
  }

}

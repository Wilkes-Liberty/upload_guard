<?php

declare(strict_types=1);

namespace Drupal\upload_guard_rescan\Drush\Commands;

use Drupal\Core\Queue\DelayedRequeueException;
use Drupal\upload_guard_rescan\Rescan;
use Drush\Attributes as CLI;
use Drush\Commands\AutowireTrait;
use Drush\Commands\DrushCommands;

/**
 * Runs a report or an explicit quarantine action on existing files.
 */
final class RescanCommands extends DrushCommands {

  use AutowireTrait;

  /**
   * Constructs the commands.
   */
  public function __construct(private readonly Rescan $rescan) {
    parent::__construct();
  }

  /**
   * Review existing files. Report-only; files are not moved or rewritten.
   */
  #[CLI\Command(name: 'upload-guard:rescan')]
  #[CLI\Option(name: 'reset', description: 'Discard the cursor and start a new run.')]
  #[CLI\Option(name: 'process', description: 'Process remaining batches in this process.')]
  public function rescan(array $options = ['reset' => FALSE, 'process' => FALSE]): int {
    $report = $this->rescan->start((bool) $options['reset']);
    if ($options['process']) {
      do {
        try {
          $batch = $this->rescan->processBatch();
        }
        catch (DelayedRequeueException $e) {
          sleep(max(1, $e->getDelay()));
          $batch = 1;
        }
      } while ($batch > 0);
      $report = $this->rescan->progress();
    }
    $payload = $report + ['results' => $this->rescan->reports()];
    $this->output()->writeln(json_encode($payload, JSON_THROW_ON_ERROR));
    return self::EXIT_SUCCESS;
  }

  /**
   * Move files that the last rescan rejected. Requires an explicit invocation.
   */
  #[CLI\Command(name: 'upload-guard:rescan-quarantine')]
  public function quarantine(): int {
    $report = $this->rescan->quarantineRejected();
    $this->output()->writeln(json_encode($report, JSON_THROW_ON_ERROR));
    return $report['failed'] === 0 ? self::EXIT_SUCCESS : self::EXIT_FAILURE;
  }

}

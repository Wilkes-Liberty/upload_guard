<?php

declare(strict_types=1);

namespace Drupal\upload_guard\Command;

use Drupal\upload_guard\Status;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Prints scanner and validation readiness as JSON for vendor/bin/dr.
 */
#[AsCommand(
  name: 'upload-guard:status',
  description: 'Print scanner and validation readiness as JSON and fail if unavailable.',
)]
final class StatusCommand {

  /**
   * Constructs the command.
   */
  public function __construct(private readonly Status $reader) {}

  /**
   * Writes the readiness report.
   */
  public function __invoke(OutputInterface $output): int {
    $report = $this->reader->report();
    $output->writeln(json_encode($report, JSON_THROW_ON_ERROR));
    return $report['ready'] ? Command::SUCCESS : Command::FAILURE;
  }

}

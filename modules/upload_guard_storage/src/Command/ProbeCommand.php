<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage\Command;

use Drupal\Core\File\FileExists;
use Drupal\Core\File\FileSystemInterface;
use Drupal\upload_guard_storage\VerifiedWriter;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Scans, publishes, reads and removes a unique harmless test object.
 */
#[AsCommand(
  name: 'upload-guard:probe',
  description: 'Scan, publish, read and remove a unique harmless test object.',
)]
final class ProbeCommand extends Command {

  /**
   * Constructs the storage probe.
   */
  public function __construct(
    private readonly FileSystemInterface $files,
    private readonly VerifiedWriter $writer,
  ) {
    parent::__construct();
  }

  /**
   * {@inheritdoc}
   */
  protected function configure(): void {
    $this->addArgument('scheme', InputArgument::OPTIONAL, 'Choose private, public, temporary or s3. Public probes may be visible.', 'private');
  }

  /**
   * {@inheritdoc}
   */
  protected function execute(InputInterface $input, OutputInterface $output): int {
    $scheme = (string) $input->getArgument('scheme');
    if (!in_array($scheme, ['private', 'public', 'temporary', 's3'], TRUE)) {
      throw new \InvalidArgumentException('Unknown destination scheme.');
    }
    $name = 'upload-guard-' . bin2hex(random_bytes(16)) . '.txt';
    $uri = $scheme . '://' . $name;
    $sample = bin2hex(random_bytes(8));
    $result = 'write_failed';
    try {
      $published = $this->writer->write($sample, $uri, FileExists::Error);
      $result = 'read_failed';
      if ($published === $uri && file_get_contents($uri, FALSE, NULL, 0, 17) === $sample) {
        $result = 'cleanup_failed';
        if ($this->files->delete($uri)) {
          $result = 'passed';
        }
      }
    }
    catch (\Throwable) {
      // Return the failed stage without exposing credentials or backend errors.
    }
    $output->writeln(json_encode(['scheme' => $scheme, 'result' => $result, 'probe' => $name], JSON_THROW_ON_ERROR));
    return $result === 'passed' ? Command::SUCCESS : Command::FAILURE;
  }

}

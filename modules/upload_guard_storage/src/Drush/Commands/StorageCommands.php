<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage\Drush\Commands;

use Drupal\Core\File\FileExists;
use Drupal\Core\File\FileSystemInterface;
use Drupal\upload_guard_storage\VerifiedWriter;
use Drush\Attributes as CLI;
use Drush\Commands\AutowireTrait;
use Drush\Commands\DrushCommands;

/**
 * Provides explicit storage qualification without writing on a status read.
 */
final class StorageCommands extends DrushCommands {

  use AutowireTrait;

  /**
   * Constructs the storage checks.
   */
  public function __construct(
    private readonly FileSystemInterface $files,
    private readonly VerifiedWriter $writer,
  ) {
    parent::__construct();
  }

  /**
   * Scan, publish, read and remove a unique harmless test object.
   */
  #[CLI\Command(name: 'upload-guard:probe')]
  #[CLI\Argument(name: 'scheme', description: 'Choose private, public, temporary or s3. Public probes may be visible.')]
  public function probe(string $scheme = 'private'): int {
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
        // Avoid deleting an object with unexpected content.
        $result = 'cleanup_failed';
        if ($this->files->delete($uri)) {
          $result = 'passed';
        }
      }
    }
    catch (\Throwable) {
      // Return the failed stage without exposing credentials or backend errors.
    }
    $this->output()->writeln(json_encode(['scheme' => $scheme, 'result' => $result, 'probe' => $name], JSON_THROW_ON_ERROR));
    return $result === 'passed' ? self::EXIT_SUCCESS : self::EXIT_FAILURE;
  }

}

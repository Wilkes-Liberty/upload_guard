<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

use Drupal\Core\File\FileSystemInterface;
use Drupal\file\FileInterface;
use Drupal\upload_guard\Event\GuardDecisionEvent;
use Drupal\upload_guard_storage\RemoteStorageInterface;

/**
 * Inspects bounded private data packages without exposing partial results.
 */
final class PackageInspector {

  private const MAX_RATIO = 100;

  /**
   * Constructs the package inspector.
   */
  public function __construct(
    private readonly UploadPolicy $policy,
    private readonly FileSystemInterface $files,
    private readonly ?RemoteStorageInterface $remote = NULL,
    private readonly ?DecisionEmitter $emitter = NULL,
  ) {}

  /**
   * Inspects an authorized managed file and calls the format validator.
   *
   * The callback receives a map of relative names to temporary read-only paths
   * and the archive SHA-256. Paths are valid only during the callback. Supply
   * the preview digest on confirmation. Every invocation repeats all scans.
   * Use the same trusted profile for preview and confirmation.
   *
   * @throws \RuntimeException
   *   If the private source, package structure or any scan cannot be verified.
   * @throws \Throwable
   *   Exceptions from the application callback propagate after cleanup.
   */
  public function inspect(FileInterface $archive, \Closure $consume, ?string $expectedDigest = NULL, ?PackageProfile $profile = NULL): mixed {
    $profile ??= new PackageProfile();
    $limits = $this->policy->limits();
    $deadline = hrtime(TRUE) + $limits['@seconds'] * 1000000000;
    $maximum = min($profile->archiveBytes, $limits['@bytes']);
    $size = (int) $archive->getSize();
    $uri = (string) $archive->getFileUri();
    $verdict = GuardDecisionEvent::REFUSED;
    $scheme = GuardDecisionEvent::schemeOf($uri);
    $bucket = GuardDecisionEvent::bucket($size);
    $entityId = !$archive->isNew() && $archive->id() ? (string) $archive->id() : NULL;
    try {
      if (!class_exists(\ZipArchive::class) || $archive->isNew() || $size < 22 || $size > $maximum
        || !str_starts_with($uri, 'private://') || strpbrk($uri, "\\\0") !== FALSE
        || array_intersect(['', '.', '..'], explode('/', substr($uri, 10)))) {
        throw new \RuntimeException('Select a supported private ZIP within the configured size limit.');
      }
      if (!$this->remote?->supports($uri)) {
        $root = $this->files->realpath('private://');
        $path = $this->files->realpath($uri);
        if (!$root || !$path || $path !== $root . '/' . substr($uri, 10) || realpath($path) !== $path || !is_file($path)) {
          throw new \RuntimeException('The private package cannot be verified.');
        }
        $uri = $path;
      }

      $handles = [];
      $zip = new \ZipArchive();
      $opened = FALSE;
      try {
        $source = $this->stage(fopen($uri, 'rb'), $size, $deadline, $handles);
        $digest = hash_file('sha256', $source);
        if (!$digest || ($expectedDigest !== NULL && !hash_equals($expectedDigest, $digest))) {
          throw new \RuntimeException('The package changed. Preview it again.');
        }
        $this->scan($archive, $source, $deadline);
        $count = $this->entryCount($source, $size, $profile->entries);
        $opened = $zip->open($source, \ZipArchive::CHECKCONS | \ZipArchive::RDONLY) === TRUE;
        if (!$opened || $zip->numFiles !== $count) {
          throw new \RuntimeException('The ZIP directory is inconsistent.');
        }
        $entries = [];
        $expanded = min($profile->expandedBytes, $limits['@bytes']);
        foreach ($this->manifest($zip, $expanded, $profile) as $name => $info) {
          $path = $this->stage($zip->getStream($name), $info['size'], $deadline, $handles);
          if (hash_file('crc32b', $path) !== sprintf('%08x', $info['crc'])) {
            throw new \RuntimeException('A package member failed its checksum.');
          }
          $this->checkContent($path);
          $this->scan($archive, $path, $deadline);
          $entries[$name] = $path;
        }
        $result = $consume($entries, $digest);
        $verdict = GuardDecisionEvent::ACCEPTED;
        return $result;
      }
      finally {
        if ($opened) {
          $zip->close();
        }
        foreach ($handles as $handle) {
          fclose($handle);
        }
      }
    }
    finally {
      $this->emitter?->emit(
        GuardDecisionEvent::PACKAGE,
        $verdict,
        'upload_guard.package',
        $scheme,
        $bucket,
        'file',
        $entityId,
      );
    }
  }

  /**
   * Caps directory allocation before libzip parses the archive.
   *
   * Only single-disk classic ZIPs without archive comments are supported.
   */
  private function entryCount(string $source, int $size, int $entries): int {
    $end = file_get_contents($source, FALSE, NULL, -22);
    if (!$end || !str_starts_with($end, "PK\x05\x06")) {
      throw new \RuntimeException('Use a standard ZIP without an archive comment.');
    }
    $info = unpack('vdisk/vstart/vlocal/vcount/Vlength/Voffset/vcomment', $end, 4);
    if (!$info || $info['disk'] || $info['start'] || $info['comment']
      || !$info['count'] || $info['count'] > $entries || $info['local'] !== $info['count']
      || $info['length'] > 65536 || $info['offset'] + $info['length'] !== $size - 22
      || file_get_contents($source, FALSE, NULL, 0, 4) !== "PK\x03\x04") {
      throw new \RuntimeException("Use one standard ZIP with at most $entries entries.");
    }
    return $info['count'];
  }

  /**
   * Checks every advertised size, path and type before expanding any member.
   */
  private function manifest(\ZipArchive $zip, int $remaining, PackageProfile $profile): array {
    $files = [];
    $seen = [];
    $directories = [];
    for ($i = 0; $i < $zip->numFiles; $i++) {
      $info = $zip->statIndex($i);
      $name = $info['name'] ?? '';
      $directory = str_ends_with($name, '/');
      $key = strtolower($directory ? substr($name, 0, -1) : $name);
      if ($name !== $zip->getNameIndex($i, \ZipArchive::FL_ENC_RAW)) {
        throw new \RuntimeException('Use unambiguous file names.');
      }
      $this->checkName($key, $directory, $seen, $directories, $profile->depth);
      if (!$zip->getExternalAttributesIndex($i, $system, $attributes)
        || !in_array(($attributes >> 16) & 0170000, [0, $directory ? 0040000 : 0100000], TRUE)
        || ($attributes & 0x400) || ($info['encryption_method'] ?? -1) !== \ZipArchive::EM_NONE
        || !in_array($info['comp_method'], [\ZipArchive::CM_STORE, \ZipArchive::CM_DEFLATE], TRUE)) {
        throw new \RuntimeException('Only unencrypted regular files and directories are supported.');
      }
      if ($directory) {
        if ($info['size'] !== 0) {
          throw new \RuntimeException('Directories cannot contain file data.');
        }
        continue;
      }
      if (!$profile->allows($name, $info['size'])) {
        throw new UnsupportedMemberException($name);
      }
      if ($info['size'] < 1 || $info['size'] > $remaining || $info['comp_size'] < 1
        || $info['size'] > self::MAX_RATIO * $info['comp_size']) {
        throw new \RuntimeException('A member is empty, too large or too highly compressed.');
      }
      $remaining -= $info['size'];
      $files[$name] = $info;
    }
    if (!$files) {
      throw new \RuntimeException('Include at least one data file.');
    }
    return $files;
  }

  /**
   * Rejects aliases, traversal and file-directory collisions in either order.
   */
  private function checkName(string $key, bool $directory, array &$seen, array &$directories, int $depth): void {
    $parts = explode('/', $key);
    if (strlen($key) > 240 || count($parts) > $depth || isset($seen[$key]) || (!$directory && isset($directories[$key]))) {
      throw new \RuntimeException("Choose unique relative names with at most $depth path components.");
    }
    $prefix = '';
    foreach ($parts as $part) {
      if (!preg_match('/^[a-z0-9_][a-z0-9_ .-]*$/D', $part) || rtrim($part, '. ') !== $part
        || preg_match('/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/D', $part)) {
        throw new \RuntimeException('Remove unsafe names from the package.');
      }
      if ($prefix !== '') {
        if (($seen[$prefix] ?? NULL) === FALSE) {
          throw new \RuntimeException('A file and directory share a name.');
        }
        $directories[$prefix] = TRUE;
      }
      $prefix = $prefix === '' ? $part : "$prefix/$part";
    }
    $seen[$key] = $directory;
  }

  /**
   * Rejects common containers and active content renamed as data.
   *
   * The consumer must still validate the full format and all references.
   */
  private function checkContent(string $path): void {
    $head = file_get_contents($path, FALSE, NULL, 0, 4096);
    if ($head === FALSE || preg_match('/^(PK\x03\x04|PK\x05\x06|PK\x07\x08|Rar!|7z\xbc\xaf|BZh|\x1f\x8b|\xfd7zXZ|\x7fELF|MZ|#!)/', $head)
      || substr($head, 257, 5) === 'ustar'
      || preg_match('/<(\?php|\?=|script\b|!doctype\s+html|html\b|svg\b)/i', $head)) {
      throw new \RuntimeException('Remove nested archives and executable content.');
    }
  }

  /**
   * Stages precisely the declared bytes under a random private name.
   */
  private function stage(mixed $input, int $size, int $deadline, array &$handles): string {
    if (!is_resource($input)) {
      throw new \RuntimeException('Cannot read the package.');
    }
    try {
      $output = tmpfile();
      if (!$output) {
        throw new \RuntimeException('Temporary storage is unavailable.');
      }
      $handles[] = $output;
      $path = realpath(stream_get_meta_data($output)['uri']);
      if (!$path || str_starts_with($path, DRUPAL_ROOT . '/') || !chmod($path, 0600)) {
        throw new \RuntimeException('Use private temporary storage outside the web root.');
      }
      while (!feof($input)) {
        $chunk = fread($input, min(65536, $size + 1));
        if ($chunk === FALSE || ($chunk === '' && !feof($input)) || strlen($chunk) > $size
          || hrtime(TRUE) > $deadline || fwrite($output, $chunk) !== strlen($chunk)) {
          throw new \RuntimeException('The stream exceeded its size or time limit.');
        }
        $size -= strlen($chunk);
      }
      if ($size !== 0 || !fflush($output) || !chmod($path, 0400)) {
        throw new \RuntimeException('The package could not be staged completely.');
      }
      return $path;
    }
    finally {
      fclose($input);
    }
  }

  /**
   * Reuses the configured scanners and releases each slot before the next.
   */
  private function scan(FileInterface $archive, string $path, int $deadline): void {
    $file = clone $archive;
    $file->setFileUri($path);
    if (hrtime(TRUE) > $deadline || $this->policy->inspect($file) !== NULL || hrtime(TRUE) > $deadline) {
      throw new \RuntimeException('Inspection failed or timed out. No files were accepted.');
    }
  }

}

<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

/**
 * Restricts the contents and cost of a trusted provider's ZIP import.
 *
 * Construct in application code only. Do not accept profile settings from a
 * request or archive. The format validator remains responsible for the data.
 */
final class PackageProfile {

  private const DEFAULT_EXTENSIONS = ['gltf', 'bin', 'png', 'jpg', 'jpeg', 'shp', 'shx', 'dbf', 'prj', 'cpg'];

  /**
   * Defines the approved content types and resource budget for one workflow.
   */
  public function __construct(
    private readonly array $extensions = self::DEFAULT_EXTENSIONS,
    private readonly array $metadata = [],
    public readonly int $entries = 32,
    public readonly int $depth = 4,
    public readonly int $archiveBytes = 33554432,
    public readonly int $expandedBytes = 33554432,
  ) {
    if (!$extensions || !array_is_list($extensions) || !array_is_list($metadata)
      || $entries < 1 || $entries > 96 || $depth < 1 || $depth > 8
      || $archiveBytes < 22 || $archiveBytes > 67108864
      || $expandedBytes < 1 || $expandedBytes > 100663296) {
      throw new \InvalidArgumentException('Choose supported package limits and file types.');
    }
    foreach ($extensions as $extension) {
      if (!in_array($extension, [...self::DEFAULT_EXTENSIONS, 'obj', 'stl'], TRUE)) {
        throw new \InvalidArgumentException('Unsupported package member extension.');
      }
    }
    foreach ($metadata as $name) {
      if (!is_string($name) || !preg_match('/^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}\.json$/D', $name)) {
        throw new \InvalidArgumentException('Use simple root JSON filenames for package metadata.');
      }
    }
  }

  /**
   * Checks an already validated relative name and its declared size.
   */
  public function allows(string $name, int $size): bool {
    if (in_array($name, $this->metadata, TRUE)) {
      return $size <= 1048576;
    }
    $base = strtolower(basename($name));
    return substr_count($base, '.') === 1 && in_array(pathinfo($base, PATHINFO_EXTENSION), $this->extensions, TRUE);
  }

}

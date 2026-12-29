<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\Core\DependencyInjection\ClassResolverInterface;
use Drupal\Core\File\FileExists;
use Drupal\Core\File\FileSystemInterface;

/**
 * Intercepts Drupal file writes while preserving the active storage backend.
 */
final class GuardedFileSystem implements FileSystemInterface {

  /**
   * Keeps the low-level filesystem independent of scanner initialization.
   */
  public function __construct(
    private readonly FileSystemInterface $inner,
    private readonly ClassResolverInterface $resolver,
  ) {}

  /**
   * Defers entity and scanner dependencies until a write actually occurs.
   */
  private function writer(): VerifiedWriter {
    return $this->resolver->getInstanceFromDefinition(VerifiedWriter::class);
  }

  /**
   * {@inheritdoc}
   */
  public function saveData($data, $destination, $fileExists = FileExists::Rename) {
    return $this->writer()->write($data, $destination, $fileExists);
  }

  /**
   * {@inheritdoc}
   */
  public function copy($source, $destination, $fileExists = FileExists::Rename) {
    return $this->writer()->transfer($source, $destination, $fileExists, FALSE);
  }

  /**
   * {@inheritdoc}
   */
  public function move($source, $destination, $fileExists = FileExists::Rename) {
    if ($this->writer()->publishBoundUpload((string) $destination)) {
      $this->discardSource((string) $source, (string) $destination);
      return $destination;
    }
    return $this->writer()->transfer($source, $destination, $fileExists, TRUE);
  }

  /**
   * {@inheritdoc}
   */
  public function moveUploadedFile($filename, $uri) {
    if ($this->writer()->publishBoundUpload($uri)) {
      return TRUE;
    }
    if (!is_uploaded_file($filename)) {
      return FALSE;
    }
    $this->writer()->transfer($filename, $uri, FileExists::Replace, TRUE);
    return TRUE;
  }

  /**
   * Removes a local source after the verified snapshot has been published.
   */
  private function discardSource(string $source, string $destination): void {
    $from = $this->inner->realpath($source);
    if ($from === FALSE) {
      $from = str_contains($source, '://') ? FALSE : $source;
    }
    $to = $this->inner->realpath($destination);
    if (!is_string($from) || $from === '' || is_link($from) || !is_file($from) || $from === $to) {
      return;
    }
    unlink($from);
  }

  /**
   * {@inheritdoc}
   */
  public function chmod($uri, $mode = NULL) {
    return $this->inner->chmod($uri, $mode);
  }

  /**
   * {@inheritdoc}
   */
  public function unlink($uri, $context = NULL) {
    return $this->inner->unlink($uri, $context);
  }

  /**
   * {@inheritdoc}
   */
  public function realpath($uri) {
    return $this->inner->realpath($uri);
  }

  /**
   * {@inheritdoc}
   */
  public function dirname($uri) {
    return $this->inner->dirname($uri);
  }

  /**
   * {@inheritdoc}
   */
  public function basename($uri, $suffix = NULL) {
    return $this->inner->basename($uri, $suffix);
  }

  /**
   * {@inheritdoc}
   */
  public function mkdir($uri, $mode = NULL, $recursive = FALSE, $context = NULL) {
    return $this->inner->mkdir($uri, $mode, $recursive, $context);
  }

  /**
   * {@inheritdoc}
   */
  public function rmdir($uri, $context = NULL) {
    return $this->inner->rmdir($uri, $context);
  }

  /**
   * {@inheritdoc}
   */
  public function tempnam($directory, $prefix) {
    return $this->inner->tempnam($directory, $prefix);
  }

  /**
   * {@inheritdoc}
   */
  public function delete($path) {
    return $this->inner->delete($path);
  }

  /**
   * {@inheritdoc}
   */
  public function deleteRecursive($path, ?callable $callback = NULL) {
    return $this->inner->deleteRecursive($path, $callback);
  }

  /**
   * {@inheritdoc}
   */
  public function prepareDirectory(&$directory, $options = self::MODIFY_PERMISSIONS) {
    return $this->inner->prepareDirectory($directory, $options);
  }

  /**
   * {@inheritdoc}
   */
  public function createFilename($basename, $directory) {
    return $this->inner->createFilename($basename, $directory);
  }

  /**
   * {@inheritdoc}
   */
  public function getDestinationFilename($destination, $fileExists = FileExists::Rename) {
    return $this->inner->getDestinationFilename($destination, $fileExists);
  }

  /**
   * {@inheritdoc}
   */
  public function getTempDirectory() {
    return $this->inner->getTempDirectory();
  }

  /**
   * {@inheritdoc}
   */
  public function scanDirectory($dir, $mask, array $options = []) {
    return $this->inner->scanDirectory($dir, $mask, $options);
  }

}

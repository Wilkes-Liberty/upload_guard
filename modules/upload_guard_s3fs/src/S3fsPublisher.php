<?php

declare(strict_types=1);

namespace Drupal\upload_guard_s3fs;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\File\Exception\FileWriteException;
use Drupal\Core\File\FileExists;
use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\StreamWrapper\StreamWrapperManager;
use Drupal\Core\StreamWrapper\StreamWrapperManagerInterface;
use Drupal\s3fs\S3fsServiceInterface;
use Drupal\s3fs\StreamWrapper\S3fsStream;
use Drupal\upload_guard_storage\RemoteStorageInterface;

/**
 * Preserves S3FS key boundaries, access settings, encryption and metadata.
 */
final class S3fsPublisher implements RemoteStorageInterface {

  /**
   * Active single-object write. Cleared even if the backend throws.
   */
  private ?array $pending = NULL;

  /**
   * Constructs the bridge with the original S3FS filesystem decorator.
   */
  public function __construct(
    private readonly StreamWrapperManagerInterface $wrappers,
    private readonly FileSystemInterface $backend,
    private readonly S3fsServiceInterface $s3fs,
    private readonly ConfigFactoryInterface $config,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function supports(string $uri): bool {
    return in_array(StreamWrapperManager::getScheme($uri), ['s3', 'public', 'private'], TRUE)
      && $this->wrappers->getViaUri($uri) instanceof S3fsStream;
  }

  /**
   * {@inheritdoc}
   */
  public function publish(string $path, string $digest, string $uri, bool $replace): void {
    $settings = $this->config->get('s3fs.settings')->get();
    if ($this->pending || !empty($settings['read_only']) || !$this->supports($uri)) {
      throw new FileWriteException('The object destination is unavailable.');
    }
    // Older SDK models can silently omit unknown request parameters.
    $client = $this->s3fs->getAmazonS3Client($settings);
    $input = $client->getApi()->getOperation('PutObject')->getInput();
    if (!$input->hasMember('ChecksumSHA256') || !$input->hasMember('IfNoneMatch')) {
      throw new FileWriteException('The S3 client lacks required write protections.');
    }
    $this->pending = [
      'path' => $path,
      'checksum' => base64_encode(hex2bin($digest)),
      'replace' => $replace,
      'protected' => FALSE,
    ];
    try {
      // S3FS maps schemes to keys and updates its own metadata cache.
      $written = $this->backend->copy($path, $uri, $replace ? FileExists::Replace : FileExists::Error);
      if ($written !== $uri || !$this->confirmed()) {
        throw new FileWriteException('The protected object write was not confirmed.');
      }
    }
    finally {
      $this->pending = NULL;
    }
  }

  /**
   * Confirms the backend invoked the alter hook for the pending request.
   */
  private function confirmed(): bool {
    return $this->pending['protected'] ?? FALSE;
  }

  /**
   * Binds only this operation to the exact bytes and collision policy.
   */
  public function protect(array &$params): void {
    if (!$this->pending) {
      return;
    }
    if ($this->pending['protected'] || ($params['SourceFile'] ?? NULL) !== $this->pending['path'] || isset($params['Body'])) {
      throw new FileWriteException('Unexpected S3 upload source.');
    }
    $params['ChecksumAlgorithm'] = 'SHA256';
    $params['ChecksumSHA256'] = $this->pending['checksum'];
    if (!$this->pending['replace']) {
      $params['IfNoneMatch'] = '*';
    }
    $this->pending['protected'] = TRUE;
  }

}

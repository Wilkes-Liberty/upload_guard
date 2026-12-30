<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\Core\File\Exception\FileWriteException;
use Drupal\Core\File\FileExists;
use Drupal\file\Upload\FileUploadHandler;
use Drupal\file\Upload\FileUploadResult;
use Drupal\file\Upload\UploadedFileInterface;
use Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber;

/**
 * Publishes only the inspected snapshot after the inner handler returns.
 *
 * Older JSON:API controllers require the concrete core upload handler.
 * Inherit its public contract and delegate uploads to the configured service,
 * including when another module has supplied a final implementation.
 *
 * @internal
 */
class VerifiedUploadHandlerBase extends FileUploadHandler {

  /**
   * Previous file.upload_handler implementation.
   *
   * Protected so a site auditor can walk the decorator chain without
   * depending on this module's internals.
   */
  protected readonly object $inner;

  /**
   * Constructs the decorator around the previous upload handler.
   *
   * @param object $inner
   *   The previous file.upload_handler implementation.
   * @param \Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber $guard
   *   Shared upload protection service.
   * @param \Drupal\upload_guard_storage\VerifiedWriter $writer
   *   Publishes the verified snapshot using the configured storage backend.
   */
  public function __construct(
    object $inner,
    private readonly UploadValidationSubscriber $guard,
    private readonly VerifiedWriter $writer,
  ) {
    $this->inner = $inner;
  }

  /**
   * Validates, then publishes the snapshot retained during that validation.
   *
   * Drupal 10's FileUploadHandler accepts a fifth $throw argument. Drupal 11
   * dropped it from FileUploadHandlerInterface, but JSON:API still forwards
   * FALSE. The extra optional parameter keeps both callers valid. Inner
   * handlers receive only as many arguments as they declare.
   *
   * @param \Drupal\file\Upload\UploadedFileInterface $uploadedFile
   *   The uploaded file.
   * @param array $validators
   *   Validators passed through to the inner handler.
   * @param string $destination
   *   Destination directory URI.
   * @param \Drupal\Core\File\FileExists|int $fileExists
   *   Collision policy forwarded to the inner handler.
   * @param bool $throw
   *   Legacy Drupal 10 flag forwarded only when the caller supplies it and
   *   the inner handler still declares it.
   *
   * @return \Drupal\file\Upload\FileUploadResult
   *   The inner handler result after a verified write or a validation refusal.
   */
  public function handleFileUpload(UploadedFileInterface $uploadedFile, array $validators = [], string $destination = 'temporary://', $fileExists = FileExists::Replace, bool $throw = TRUE): FileUploadResult {
    $snapshot = new VerifiedSnapshot();
    $replace = $fileExists === FileExists::Replace || $fileExists === 1;
    $args = func_get_args();
    $this->writer->bindUpload($snapshot, $replace);
    try {
      $result = $this->guard->duringUpload(
        (string) $uploadedFile->getRealPath(),
        $snapshot->retain(...),
        fn(): FileUploadResult => $this->delegate($args),
      );
      if (!$result instanceof FileUploadResult) {
        throw new FileWriteException('The upload handler returned an unexpected result.');
      }
      if ($result->hasViolations()) {
        return $result;
      }
      if ($snapshot->wasPublished()) {
        return $result;
      }
      if ($snapshot->isRetained()) {
        $this->writer->publish($snapshot, $this->destinationUri($result), TRUE);
        return $result;
      }
      throw new FileWriteException('The upload was not verified.');
    }
    finally {
      $snapshot->release();
      $this->writer->unbindUpload();
    }
  }

  /**
   * Forwards unknown public methods to the inner handler.
   *
   * @param string $name
   *   Method name.
   * @param array $arguments
   *   Method arguments.
   *
   * @return mixed
   *   The inner handler's return value.
   */
  public function __call(string $name, array $arguments): mixed {
    return $this->inner->{$name}(...$arguments);
  }

  /**
   * Calls the inner handleFileUpload() and requires a result object.
   *
   * @param array $args
   *   Arguments supplied by the original caller.
   *
   * @return \Drupal\file\Upload\FileUploadResult
   *   The inner handler result.
   */
  private function delegate(array $args): FileUploadResult {
    $upload = [$this->inner, 'handleFileUpload'];
    if (!is_callable($upload)) {
      throw new FileWriteException('The upload handler is unavailable.');
    }
    $method = new \ReflectionMethod($this->inner, 'handleFileUpload');
    if (!$method->isVariadic() && count($args) > $method->getNumberOfParameters()) {
      $args = array_slice($args, 0, $method->getNumberOfParameters());
    }
    $result = $upload(...$args);
    if (!$result instanceof FileUploadResult) {
      throw new FileWriteException('The upload handler returned an unexpected result.');
    }
    return $result;
  }

  /**
   * Reads the destination URI from a successful upload result.
   *
   * @param \Drupal\file\Upload\FileUploadResult $result
   *   Result returned by the inner handler.
   *
   * @return string
   *   Destination URI of the managed file.
   */
  private function destinationUri(FileUploadResult $result): string {
    try {
      $uri = $result->getFile()->getFileUri();
    }
    catch (\Throwable) {
      throw new FileWriteException('The upload handler did not provide a destination.');
    }
    if (!is_string($uri) || $uri === '') {
      throw new FileWriteException('The upload handler did not provide a destination.');
    }
    return $uri;
  }

}

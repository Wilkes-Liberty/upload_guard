<?php

declare(strict_types=1);

namespace Drupal\file_gate_upload_guard\EventSubscriber;

use Drupal\Core\Entity\EntityRepositoryInterface;
use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\KeyValueStore\KeyValueFactoryInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\file\FileInterface;
use Drupal\upload_guard\UploadPolicy;
use Drupal\upload_guard_storage\VerifiedWriter;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Adds a veto after File Gate authorization, before response preparation.
 */
final class DeliverySubscriber implements EventSubscriberInterface {

  use StringTranslationTrait;

  /**
   * Constructs the delivery subscriber.
   */
  public function __construct(
    private readonly UploadPolicy $policy,
    private readonly EntityRepositoryInterface $repository,
    private readonly FileSystemInterface $fileSystem,
    private readonly KeyValueFactoryInterface $store,
    private readonly LoggerInterface $logger,
    private readonly ?VerifiedWriter $writer,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [KernelEvents::RESPONSE => ['check', 200]];
  }

  /**
   * Leaves denied requests and authentication challenges to File Gate.
   */
  public function check(ResponseEvent $event): void {
    $request = $event->getRequest();
    $route = $request->attributes->get('_route');
    $response = $event->getResponse();
    if (!in_array($route, ['file_gate.mint', 'file_gate.download'], TRUE) || !$response->isSuccessful()) {
      return;
    }
    $mint = $route === 'file_gate.mint';
    try {
      if ($mint) {
        // Use the authorized result, never a file ID from the request body.
        $data = json_decode((string) $response->getContent(), TRUE, 16, JSON_THROW_ON_ERROR);
        parse_str((string) parse_url($data['path'] ?? '', PHP_URL_QUERY), $query);
        $uuid = $query['f'] ?? '';
      }
      else {
        $uuid = $request->query->get('f');
      }
      $file = $uuid && is_string($uuid) ? $this->repository->loadEntityByUuid('file', $uuid) : NULL;
      $uri = $file instanceof FileInterface ? (string) $file->getFileUri() : '';
      if (!$file instanceof FileInterface || !str_starts_with($uri, 'private://')) {
        throw new \UnexpectedValueException();
      }
      if (!$mint && (!$response instanceof BinaryFileResponse || $response->getFile()->getPathname() !== $uri)) {
        throw new \UnexpectedValueException();
      }

      $onClean = function (string $snapshot, string $digest) use ($uuid, $response): void {
        // Associate a UUID with one immutable version across grant methods.
        $bindings = $this->store->get('file_gate_upload_guard');
        $bindings->setIfNotExists($uuid, $digest);
        if ($bindings->get($uuid) !== $digest) {
          throw new \UnexpectedValueException();
        }
        if ($response instanceof BinaryFileResponse) {
          $response->setFile($this->snapshot($snapshot, $digest));
        }
      };
      $path = $this->fileSystem->realpath($uri);
      if (!$path && $this->writer) {
        $this->writer->inspectPrivate($uri, $onClean);
        return;
      }
      $directory = $this->fileSystem->realpath('private://');
      if (!$path || !$directory || !str_starts_with($path, rtrim($directory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR) || is_link($uri)) {
        throw new \UnexpectedValueException();
      }
      $local = clone $file;
      $local->setFileUri($path);
      if ($this->policy->inspect($local, $onClean) === NULL) {
        return;
      }
    }
    catch (\Throwable) {
      // Never put a local path, scanner output or grant in a public response.
    }
    $this->logger->warning('File Gate response withheld by Upload Guard on @route.', ['@route' => $route]);
    $message = (string) $this->t('This file is unavailable for delivery.');
    $denied = $mint ? new JsonResponse(['error' => $message], 503) : new Response($message, 503);
    $denied->headers->set('Cache-Control', 'private, no-store');
    $event->setResponse($denied);
  }

  /**
   * Serves the verified bytes even if the original is replaced after checks.
   */
  private function snapshot(string $path, string $digest): \SplTempFileObject {
    $copy = new \SplTempFileObject();
    $input = new \SplFileObject($path, 'rb');
    $hash = hash_init('sha256');
    while (!$input->eof()) {
      $chunk = $input->fread(65536);
      if ($chunk === FALSE || $copy->fwrite($chunk) !== strlen($chunk)) {
        throw new \RuntimeException();
      }
      hash_update($hash, $chunk);
    }
    if (!hash_equals($digest, hash_final($hash))) {
      throw new \RuntimeException();
    }
    $copy->rewind();
    return $copy;
  }

}

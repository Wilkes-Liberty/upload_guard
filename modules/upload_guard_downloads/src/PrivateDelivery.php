<?php

declare(strict_types=1);

namespace Drupal\upload_guard_downloads;

use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\upload_guard\DeliverySnapshot;
use Drupal\upload_guard_storage\VerifiedWriter;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Inspects the file selected by Drupal after download access checks.
 */
final class PrivateDelivery implements EventSubscriberInterface {

  use StringTranslationTrait;

  /**
   * Constructs the private delivery service.
   */
  public function __construct(private readonly VerifiedWriter $writer) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [KernelEvents::RESPONSE => ['check', 200]];
  }

  /**
   * Keeps core denials intact and refuses unexpected successful responses.
   */
  public function check(ResponseEvent $event): void {
    $request = $event->getRequest();
    $original = $event->getResponse();
    // Core rewrites ordinary private paths to system.files before routing.
    // Leave other schemes and denied requests under their existing policies.
    $route = $request->attributes->get('_route');
    $private = $route === 'system.private_file_download'
      || ($route === 'system.files' && $request->attributes->get('scheme', 'private') === 'private');
    if (!$private || $original->getStatusCode() >= 400) {
      return;
    }
    // A private file access hook can bind delivery to a reviewed revision.
    // Never read the expected digest from query parameters or client headers.
    $expected = $request->attributes->get('_upload_guard_expected_sha256');
    $event->setResponse($this->deliver($original, $expected, $request->isMethod('HEAD')));
  }

  /**
   * Streams a bounded snapshot. Never reopen a mutable URI after scanning.
   */
  public function deliver(Response $original, ?string $expected, bool $head): Response {
    try {
      if (!$original instanceof BinaryFileResponse || $original->getStatusCode() !== 200) {
        throw new \UnexpectedValueException();
      }
      $uri = $original->getFile()->getPathname();
      $stream = NULL;
      $this->writer->inspectPrivate($uri, static function (string $path, string $digest) use (&$stream, $expected): void {
        if ($expected !== NULL && !hash_equals($expected, $digest)) {
          throw new \UnexpectedValueException();
        }
        $stream = DeliverySnapshot::copy($path, $digest);
      });
      if (!$stream instanceof \SplTempFileObject) {
        throw new \UnexpectedValueException();
      }
      $size = $stream->fstat()['size'];
      $response = new StreamedResponse(static function () use ($stream, $head): void {
        if (!$head) {
          $stream->rewind();
          $stream->fpassthru();
        }
      });
      // Preserve access hook headers but discard stale metadata and offloading.
      $response->headers = clone $original->headers;
      $remove = [
        'ETag',
        'Last-Modified',
        'Content-Range',
        'Content-Encoding',
        'X-Sendfile',
        'X-Accel-Redirect',
        'Digest',
        'Content-MD5',
      ];
      foreach ($remove as $header) {
        $response->headers->remove($header);
      }
      $response->headers->set('Content-Length', (string) $size);
      $response->headers->set('Accept-Ranges', 'none');
      $response->headers->set('Cache-Control', 'private, no-store');
      return $response;
    }
    catch (\Throwable) {
      // A refusal must never inherit the file headers or reveal its path.
      $message = $this->t('This file could not be verified. Try again later or contact the site administrator.');
      return new Response($head ? '' : (string) $message, 503, [
        'Cache-Control' => 'private, no-store',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'X-Content-Type-Options' => 'nosniff',
      ]);
    }
  }

}

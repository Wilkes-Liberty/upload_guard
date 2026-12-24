<?php

declare(strict_types=1);

namespace Drupal\upload_guard_signed;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Component\Utility\Crypt;
use Drupal\Core\DependencyInjection\ClassResolverInterface;
use Drupal\Core\Entity\EntityRepositoryInterface;
use Drupal\Core\PrivateKey;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Site\Settings;
use Drupal\Core\Url;
use Drupal\file\FileInterface;
use Drupal\system\FileDownloadController;
use Drupal\upload_guard_downloads\PrivateDelivery;
use Drupal\upload_guard_storage\VerifiedWriter;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/**
 * Signs a specific private file version for the current authenticated account.
 */
final class SignedDownload {

  /**
   * Constructs the link issuer and controller.
   */
  public function __construct(
    private readonly AccountInterface $account,
    private readonly TimeInterface $time,
    private readonly PrivateKey $key,
    private readonly EntityRepositoryInterface $entities,
    private readonly ClassResolverInterface $resolver,
    private readonly VerifiedWriter $writer,
    private readonly PrivateDelivery $delivery,
  ) {}

  /**
   * Returns a short-lived URL. Callers must keep it out of shared caches.
   */
  public function issue(FileInterface $file, int $seconds = 120): Url {
    if ($seconds < 1 || $seconds > 900 || $file->isNew()) {
      throw new \InvalidArgumentException();
    }
    $uuid = (string) $file->uuid();
    $response = $this->authorize($uuid);
    $digest = NULL;
    $this->writer->inspectPrivate($response->getFile()->getPathname(), static function (string $path, string $hash) use (&$digest): void {
      $digest = $hash;
    });
    $expires = $this->time->getCurrentTime() + $seconds;
    $signature = $this->sign($uuid, $expires, $digest);
    return Url::fromRoute('upload_guard_signed.download', compact('uuid', 'expires', 'digest', 'signature'));
  }

  /**
   * Rechecks the signature, access and bytes on every request.
   */
  public function download(Request $request, string $uuid, string $expires, string $digest, string $signature): Response {
    if ((int) $expires <= $this->time->getCurrentTime() || !hash_equals($this->sign($uuid, (int) $expires, $digest), $signature)) {
      throw new AccessDeniedHttpException();
    }
    return $this->delivery->deliver($this->authorize($uuid), $digest, $request->isMethod('HEAD'));
  }

  /**
   * Uses core's download hooks at both issuance and redemption.
   */
  private function authorize(string $uuid): BinaryFileResponse {
    $file = $this->entities->loadEntityByUuid('file', $uuid);
    $uri = $file instanceof FileInterface ? (string) $file->getFileUri() : '';
    if (!$this->account->isAuthenticated() || !str_starts_with($uri, 'private://')) {
      throw new AccessDeniedHttpException();
    }
    $controller = $this->resolver->getInstanceFromDefinition(FileDownloadController::class);
    $response = $controller->download(new Request(['file' => substr($uri, 10)]));
    if ($response->getFile()->getPathname() !== $uri) {
      throw new AccessDeniedHttpException();
    }
    return $response;
  }

  /**
   * Separates these signatures from other uses of the site key.
   */
  private function sign(string $uuid, int $expires, string $digest): string {
    $data = implode(':', ['upload_guard_signed', $this->account->id(), $uuid, $expires, $digest]);
    return Crypt::hmacBase64($data, $this->key->get() . Settings::getHashSalt());
  }

}

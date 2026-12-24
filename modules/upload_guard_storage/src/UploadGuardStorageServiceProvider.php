<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\DependencyInjection\ServiceProviderBase;
use Drupal\file\Upload\FileUploadHandler;
use Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Retains core's validators, locking, entity handling and constructor wiring.
 */
final class UploadGuardStorageServiceProvider extends ServiceProviderBase {

  /**
   * {@inheritdoc}
   */
  public function alter(ContainerBuilder $container): void {
    $handler = $container->getDefinition('file.upload_handler');
    if ($handler->getClass() !== FileUploadHandler::class) {
      throw new \LogicException('Verified storage requires the core upload handler.');
    }
    $handler->setClass(VerifiedUploadHandler::class)->addMethodCall('setGuard', [
      new Reference(UploadValidationSubscriber::class),
      new Reference(VerifiedWriter::class),
    ]);
  }

}

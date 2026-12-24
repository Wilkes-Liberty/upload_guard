<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\DependencyInjection\ServiceProviderBase;
use Drupal\file\FileRepository;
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
    $services = [
      'file.upload_handler' => [
        FileUploadHandler::class,
        VerifiedUploadHandler::class,
        UploadValidationSubscriber::class,
      ],
      'file.repository' => [FileRepository::class, VerifiedRepository::class, 'upload_guard.policy'],
    ];
    foreach ($services as $id => [$core, $replacement, $dependency]) {
      $definition = $container->getDefinition($id);
      if ($definition->getClass() !== $core) {
        throw new \LogicException("Verified storage requires the core $id implementation.");
      }
      $definition->setClass($replacement)->addMethodCall('setGuard', [new Reference($dependency)]);
    }
  }

}

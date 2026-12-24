<?php

declare(strict_types=1);

namespace Drupal\upload_guard;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\DependencyInjection\ServiceProviderBase;
use Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Applies upload policy at contrib's existing validation subscription.
 */
final class UploadGuardServiceProvider extends ServiceProviderBase {

  /**
   * {@inheritdoc}
   */
  public function alter(ContainerBuilder $container): void {
    // Keep one validation path whether or not ClamAV is installed.
    $id = 'upload_guard.validator';
    if ($container->hasDefinition('clamav.file_validation_subscriber')) {
      $id = 'clamav.file_validation_subscriber';
    }
    else {
      $container->register($id)->addTag('event_subscriber');
    }
    $container->getDefinition($id)
      ->setClass(UploadValidationSubscriber::class)
      ->setArguments([new Reference('upload_guard.policy')]);
    $container->setAlias(UploadValidationSubscriber::class, $id);
  }

}

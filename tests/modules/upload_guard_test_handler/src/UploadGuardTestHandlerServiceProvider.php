<?php

declare(strict_types=1);

namespace Drupal\upload_guard_test_handler;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\DependencyInjection\ServiceProviderBase;

/**
 * Replaces core's upload handler with a final class before decoration.
 */
final class UploadGuardTestHandlerServiceProvider extends ServiceProviderBase {

  /**
   * {@inheritdoc}
   */
  public function alter(ContainerBuilder $container): void {
    if ($container->hasDefinition('file.upload_handler')) {
      $container->getDefinition('file.upload_handler')->setClass(SecureFileUploadHandler::class);
    }
  }

}

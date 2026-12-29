<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\DependencyInjection\ServiceProviderBase;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;

/**
 * Decorates the upload handler after other modules have replaced or wrapped it.
 */
final class UploadGuardStorageServiceProvider extends ServiceProviderBase {

  /**
   * {@inheritdoc}
   */
  public function register(ContainerBuilder $container): void {
    // Run before Symfony's decorator pass so the wrapper is applied.
    $container->addCompilerPass(new UploadHandlerDecoratorPass(), PassConfig::TYPE_BEFORE_OPTIMIZATION, 10);
  }

}

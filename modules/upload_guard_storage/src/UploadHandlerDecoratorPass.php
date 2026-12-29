<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

use Drupal\upload_guard\EventSubscriber\UploadValidationSubscriber;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Wraps whatever class currently implements file.upload_handler.
 */
final class UploadHandlerDecoratorPass implements CompilerPassInterface {

  /**
   * Outer wrapper. Other upload scanners decorate the same service at 0.
   */
  public const DECORATION_PRIORITY = 100;

  /**
   * {@inheritdoc}
   */
  public function process(ContainerBuilder $container): void {
    if (!$container->hasDefinition('file.upload_handler')) {
      return;
    }
    $id = 'upload_guard_storage.upload_handler';
    if ($container->hasDefinition($id)) {
      return;
    }
    $container->register($id, VerifiedUploadHandler::class)
      ->setPublic(TRUE)
      ->setDecoratedService('file.upload_handler', $id . '.inner', self::DECORATION_PRIORITY)
      ->setArguments([
        new Reference($id . '.inner'),
        new Reference(UploadValidationSubscriber::class),
        new Reference(VerifiedWriter::class),
      ]);
  }

}

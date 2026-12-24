<?php

declare(strict_types=1);

namespace Drupal\upload_guard_quarantine\Plugin\QueueWorker;

use Drupal\Core\Plugin\ContainerFactoryPluginInterface;
use Drupal\Core\Queue\Attribute\QueueWorker;
use Drupal\Core\Queue\QueueWorkerBase;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\upload_guard_quarantine\Quarantine;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Runs deferred inspections under cron or a dedicated queue runner.
 */
#[QueueWorker(
  id: 'upload_guard_quarantine',
  title: new TranslatableMarkup('Inspect quarantined submissions'),
  cron: ['time' => 60],
)]
final class Inspect extends QueueWorkerBase implements ContainerFactoryPluginInterface {

  /**
   * Intake service.
   */
  protected Quarantine $intake;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container, array $configuration, $plugin_id, $plugin_definition): static {
    $worker = new static($configuration, $plugin_id, $plugin_definition);
    $worker->intake = $container->get(Quarantine::class);
    return $worker;
  }

  /**
   * {@inheritdoc}
   */
  public function processItem($data): void {
    $this->intake->process($data);
  }

}

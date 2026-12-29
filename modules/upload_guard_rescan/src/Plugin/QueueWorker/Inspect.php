<?php

declare(strict_types=1);

namespace Drupal\upload_guard_rescan\Plugin\QueueWorker;

use Drupal\Core\Plugin\ContainerFactoryPluginInterface;
use Drupal\Core\Queue\Attribute\QueueWorker;
use Drupal\Core\Queue\QueueWorkerBase;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\upload_guard_rescan\Rescan;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Inspects the next batch of existing files under cron or a queue runner.
 */
#[QueueWorker(
  id: 'upload_guard_rescan',
  title: new TranslatableMarkup('Rescan existing files'),
  cron: ['time' => 60],
)]
final class Inspect extends QueueWorkerBase implements ContainerFactoryPluginInterface {

  /**
   * Rescan service.
   */
  protected Rescan $rescan;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container, array $configuration, $plugin_id, $plugin_definition): static {
    $worker = new static($configuration, $plugin_id, $plugin_definition);
    $worker->rescan = $container->get(Rescan::class);
    return $worker;
  }

  /**
   * {@inheritdoc}
   */
  public function processItem($data): void {
    $runId = $this->rescan->progress()['run_id'];
    if (!is_string($data) || $data === '' || $data !== $runId) {
      return;
    }
    $this->rescan->processBatch();
    if ($this->rescan->progress()['status'] === 'running') {
      $this->rescan->enqueue();
    }
  }

}

<?php

declare(strict_types=1);

namespace Drupal\upload_guard_mcp\Plugin\tool\Tool;

use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\mcp_sentinel\Plugin\tool\Tool\McpEntityToolTrait;
use Drupal\mcp_sentinel\Plugin\tool\Tool\McpGovernedToolBase;
use Drupal\tool\Attribute\Tool;
use Drupal\tool\ExecutableResult;
use Drupal\tool\Tool\ToolOperation;
use Drupal\tool\TypedData\OutputDefinition;
use Drupal\upload_guard\Status;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Provides a governed read for Upload Guard.
 */
#[Tool(
  id: 'upload_guard_get_coverage',
  label: new TranslatableMarkup('Upload Guard · get coverage'),
  description: new TranslatableMarkup('Report current scanner readiness and validation coverage. This is not a file verdict or a download grant.'),
  operation: ToolOperation::Read,
  permission: 'use upload guard mcp,view upload guard coverage',
  output_definitions: [
    'ready' => new OutputDefinition(
      'boolean',
      new TranslatableMarkup('Ready'),
      new TranslatableMarkup('Ready.'),
    ),
    'scanner_ready' => new OutputDefinition(
      'boolean',
      new TranslatableMarkup('Scanner ready'),
      new TranslatableMarkup('Scanner ready.'),
    ),
    'validation_ready' => new OutputDefinition(
      'boolean',
      new TranslatableMarkup('Validation ready'),
      new TranslatableMarkup('Validation ready.'),
    ),
    'automatic_validation' => new OutputDefinition(
      'boolean',
      new TranslatableMarkup('Automatic scans'),
      new TranslatableMarkup('The configured scope includes ordinary Drupal file validation.'),
    ),
    'verified_storage' => new OutputDefinition(
      'boolean',
      new TranslatableMarkup('Verified storage'),
      new TranslatableMarkup('Verified storage.'),
    ),
    's3fs_enabled' => new OutputDefinition(
      'boolean',
      new TranslatableMarkup('S3fs enabled'),
      new TranslatableMarkup('S3fs enabled.'),
    ),
    'file_gate_enabled' => new OutputDefinition(
      'boolean',
      new TranslatableMarkup('File gate enabled'),
      new TranslatableMarkup('File gate enabled.'),
    ),
  ],
)]
final class GetCoverage extends McpGovernedToolBase {

  use McpEntityToolTrait;

  /**
   * The coverage reader.
   */
  protected Status $statusReader;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container, array $configuration, $plugin_id, $plugin_definition) {
    $instance = parent::create($container, $configuration, $plugin_id, $plugin_definition);
    $instance->statusReader = $container->get(Status::class);
    return $instance;
  }

  /**
   * {@inheritdoc}
   */
  protected function checkGovernedDiscoveryAccess(AccountInterface $account): AccessResultInterface {
    return $this->checkGovernedAccess([], $account);
  }

  /**
   * {@inheritdoc}
   */
  protected function checkGovernedAccess(array $values, AccountInterface $account): AccessResultInterface {
    $profile = $this->governancePolicyResolver?->resolve($account);
    if (!$profile?->allowsRead()) {
      return AccessResult::forbidden()->setCacheMaxAge(0);
    }
    return AccessResult::allowedIfHasPermissions($account, [
      'use upload guard mcp',
      'view upload guard coverage',
    ])->setCacheMaxAge(0);
  }

  /**
   * {@inheritdoc}
   */
  protected function doExecute(array $values): ExecutableResult {
    $refusal = ExecutableResult::failure($this->t('This report is unavailable.'));
    try {
      // Direct Tool API execution can omit the discovery and access steps.
      if (!$this->checkAccess($values, $this->currentUser)) {
        return $refusal;
      }
      $profile = $this->governancePolicyResolver?->resolve($this->currentUser);
      if (!$profile || !$this->governanceExfiltrationGuard || !$this->governanceRateLimiter) {
        return $refusal;
      }
      if ($limited = $this->checkRateLimit($profile, $this->getPluginId())) {
        return $limited;
      }
      $report = $this->report();
      $size = strlen(json_encode($report, JSON_THROW_ON_ERROR));
      if ($size > 8192 || $this->governanceExfiltrationGuard->exceedsResponseSizeCap($size, $profile)) {
        return $refusal;
      }
      return ExecutableResult::success($this->t('Report available.'), $report);
    }
    catch (\Throwable $exception) {
      // Never relay the exception text, identifiers or source content.
      $this->logger->warning('Report unavailable (@type).', ['@type' => get_class($exception)]);
      return $refusal;
    }
  }

  /**
   * Returns only the approved report fields.
   */
  private function report(): array {
    $report = $this->statusReader->report();
    $report['automatic_validation'] = $report['scan_scope'] === 'all';
    return array_intersect_key($report, array_flip([
      'ready', 'scanner_ready', 'validation_ready', 'verified_storage',
      's3fs_enabled', 'file_gate_enabled', 'automatic_validation',
    ]));
  }

}

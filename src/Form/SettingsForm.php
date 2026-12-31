<?php

declare(strict_types=1);

namespace Drupal\upload_guard\Form;

use Drupal\Core\Form\ConfigFormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Url;
use Drupal\upload_guard\Status;
use Drupal\upload_guard\UploadPolicy;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Edits upload limits while keeping required scanners under server control.
 */
final class SettingsForm extends ConfigFormBase {

  /**
   * The policy used by the upload validator.
   */
  protected UploadPolicy $policy;

  /**
   * The scanner and validation status reader.
   */
  protected Status $status;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    $form = new static($container->get('config.factory'), $container->get('config.typed'));
    $form->policy = $container->get('upload_guard.policy');
    $form->status = $container->get(Status::class);
    return $form;
  }

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'upload_guard_settings_form';
  }

  /**
   * {@inheritdoc}
   */
  protected function getEditableConfigNames(): array {
    return ['upload_guard.settings'];
  }

  /**
   * {@inheritdoc}
   */
  public function buildForm(array $form, FormStateInterface $form_state): array {
    $report = $this->status->report();
    $checks = $this->status->checkMessages($report);
    if (!$report['validation_ready']) {
      $checks[] = $this->t('Check for missing or duplicate upload validators and conflicting antivirus file constraints.');
    }
    $form['readiness'] = [
      '#theme' => 'item_list',
      '#title' => $report['ready'] ? $this->t('Upload checks are ready') : $this->t('Upload protection needs attention'),
      '#items' => $checks,
    ];
    $form['intro'] = [
      '#markup' => '<p>' . $this->t('Every required scanner must accept each protected file. If a scanner is unavailable, protected uploads stop. The checks above use the current settings and do not scan a file.') . '</p>',
    ];
    $choices = [
      'all' => $this->t('All new files during Drupal validation (default)'),
      'integrations' => $this->t('Explicit integrations only'),
    ];
    $locked = $this->policy->isLocked('scan_scope');
    $form['scan_scope'] = [
      '#title' => $this->t('Scan scope'),
      '#description' => $this->t('Choose explicit integrations only if you want to skip automatic scans for ordinary uploads. Upload Guard replaces the ClamAV validation listener, so it will not scan those files either. Drupal field rules still apply. Package imports follow the policy set by the site operator. Verified storage still requires a live scanner.'),
    ];
    if ($locked) {
      $form['scan_scope'] += [
        '#type' => 'item',
        '#markup' => $choices[$report['scan_scope']],
      ];
      $form['scope_lock'] = [
        '#markup' => '<p>' . $this->t('A server setting or configuration override controls the scan scope.') . '</p>',
      ];
    }
    else {
      $form['scan_scope'] += [
        '#type' => 'radios',
        '#options' => $choices,
        '#required' => TRUE,
        '#default_value' => $report['scan_scope'],
      ];
    }
    if ($report['verified_storage']) {
      $form['storage_notice'] = [
        '#markup' => '<p>' . $this->t('Verified storage is enabled. It still scans Drupal uploads and filesystem writes in both modes.') . '</p>',
      ];
    }
    $form['limits'] = [
      '#type' => 'fieldset',
      '#title' => $this->t('Upload limits'),
    ];
    $bytes = $report['maximum_bytes'];
    // Preserve the exact byte limit when displaying an existing configuration.
    $unit = $bytes % 1048576 === 0 ? 1048576 : ($bytes % 1024 === 0 ? 1024 : 1);
    $fields = [
      'maximum_bytes' => [
        $this->t('Maximum file size'),
        $this->t('Enter a whole number and choose a unit. The maximum is 1 GiB (1,024 MiB). Check the limits in PHP, your web server, the scanner and each upload field. The lowest limit applies.'),
        1073741824,
      ],
      'signature_max_age_hours' => [
        $this->t('Maximum ClamAV signature age in hours'),
        $this->t('Choose 1 to 168 hours. ClamAV must have signatures this recent. Other scanners manage their own updates.'),
        168,
      ],
      'max_concurrent_scans' => [
        $this->t('Concurrent scan slots'),
        $this->t('Choose 1 to 4 slots to match scanner capacity. When all slots are busy, users must retry their upload.'),
        4,
      ],
      'maximum_seconds' => [
        $this->t('Scan time limit in seconds'),
        $this->t('Choose 1 to 110 seconds. Late results are rejected. Set shorter timeouts on the scanner and its connection.'),
        110,
      ],
    ];
    $editable = FALSE;
    foreach ($fields as $key => [$label, $description, $maximum]) {
      if ($this->policy->isLocked($key)) {
        $form['limits'][$key] = [
          '#type' => 'item',
          '#title' => $label,
          '#markup' => $key === 'maximum_bytes'
            ? $this->t('@size bytes', ['@size' => number_format($bytes)])
            : (string) $report[$key],
          '#description' => $this->t('Managed by a server setting or configuration override. Contact the site operator to change this limit.'),
        ];
        continue;
      }
      $editable = TRUE;
      $form['limits'][$key] = [
        '#type' => 'number',
        '#title' => $label,
        '#description' => $description,
        '#required' => TRUE,
        '#min' => 1,
        '#max' => $maximum,
        '#step' => 1,
        '#default_value' => $report[$key],
      ];
      if ($key === 'maximum_bytes') {
        $form['limits'][$key]['#default_value'] = $bytes > 0 ? intdiv($bytes, $unit) : NULL;
        $form['limits']['size_unit'] = [
          '#type' => 'select',
          '#title' => $this->t('File size unit'),
          '#options' => [
            1048576 => $this->t('MiB (1,048,576 bytes)'),
            1024 => $this->t('KiB (1,024 bytes)'),
            1 => $this->t('Bytes'),
          ],
          '#default_value' => $unit,
          '#required' => TRUE,
        ];
      }
    }
    if (!$editable) {
      $form['managed'] = [
        '#markup' => '<p>' . $this->t('All limits are managed outside this form.') . '</p>',
      ];
    }
    $links = [];
    foreach ([
      'clamav.admin_display' => $this->t('Configure ClamAV'),
      'upload_guard_reports.coverage' => $this->t('Review upload coverage'),
      'system.status' => $this->t('View the site status report'),
    ] as $route => $title) {
      $url = Url::fromRoute($route);
      if ($url->access()) {
        $links[] = ['#type' => 'link', '#title' => $title, '#url' => $url];
      }
    }
    if ($links) {
      $form['reports'] = ['#theme' => 'item_list', '#items' => $links];
    }
    $form = parent::buildForm($form, $form_state);
    $form['actions']['submit']['#access'] = $editable || !$locked;
    return $form;
  }

  /**
   * {@inheritdoc}
   */
  public function validateForm(array &$form, FormStateInterface $form_state): void {
    parent::validateForm($form, $form_state);
    if (isset($form['limits']['size_unit'])) {
      $size = (int) $form_state->getValue('maximum_bytes');
      $unit = (int) $form_state->getValue('size_unit');
      if ($unit < 1 || $size < 1 || $size > intdiv(1073741824, $unit)) {
        $form_state->setErrorByName('maximum_bytes', $this->t('Choose a file size between 1 byte and 1,024 MiB.'));
      }
    }
  }

  /**
   * {@inheritdoc}
   */
  public function submitForm(array &$form, FormStateInterface $form_state): void {
    $config = $this->config('upload_guard.settings');
    if (!$this->policy->isLocked('scan_scope') && $form['scan_scope']['#type'] === 'radios') {
      $config->set('scan_scope', $form_state->getValue('scan_scope'));
    }
    foreach (['maximum_bytes', 'signature_max_age_hours', 'max_concurrent_scans', 'maximum_seconds'] as $key) {
      if ($this->policy->isLocked($key) || $form['limits'][$key]['#type'] !== 'number') {
        continue;
      }
      $value = (int) $form_state->getValue($key);
      if ($key === 'maximum_bytes') {
        $value *= (int) $form_state->getValue('size_unit');
      }
      $config->set($key, $value);
    }
    $config->save();
    parent::submitForm($form, $form_state);
  }

}

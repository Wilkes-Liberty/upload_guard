<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Functional;

use Drupal\Tests\BrowserTestBase;

/**
 * Shared functional fixture.
 */
abstract class UploadGuardFunctionalTestBase extends BrowserTestBase {

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

}

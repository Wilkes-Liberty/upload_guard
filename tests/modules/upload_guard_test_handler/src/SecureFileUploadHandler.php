<?php

declare(strict_types=1);

namespace Drupal\upload_guard_test_handler;

use Drupal\file\Upload\FileUploadHandler;

/**
 * Final replacement for file.upload_handler, matching a site-specific scanner.
 */
final class SecureFileUploadHandler extends FileUploadHandler {}

<?php

declare(strict_types=1);

namespace Drupal\upload_guard_storage;

/**
 * Publishes verified uploads through the core handler contract.
 *
 * The core parent implements FileUploadHandlerInterface on versions that
 * provide it. Older versions inject the concrete parent into JSON:API.
 */
final class VerifiedUploadHandler extends VerifiedUploadHandlerBase {

}

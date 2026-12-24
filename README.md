# Upload Guard

I use Upload Guard to require an explicit clean result from every selected scanner for new files
that pass through Drupal file validation. It supports Drupal 10.3 and 11.
The optional File Gate integration runs on Drupal 11.4 or later within 11.x.

## Installation and upgrades

**Existing sites using ClamAV** should explicitly require
`composer require drupal/clamav:^2.1` before updating Upload Guard. Scanner
packages are now optional Composer dependencies. Keep the ClamAV module
enabled for the default policy. Review the lock file before deployment.
Rebuild caches and verify readiness before reopening upload traffic.

Upload Guard can run independently of File Gate and works with either the
ClamAV integration or the optional Antivirus scanner registry. A missing
provider blocks protected uploads. No scanner is selected automatically
when a required one fails.

## Default ClamAV policy

1. Install drupal/upload_guard and drupal/clamav ^2.1. Enable clamav.
2. Configure ClamAV to use a private TCP or Unix socket. Enable scanning,
   block unchecked files and run the daemon in UTC with signature updates.
3. Set an explicit byte limit in settings.php. This example permits 32 MiB.

    $settings['upload_guard'] = [
      'maximum_bytes' => 32 * 1024 * 1024,
      'signature_max_age_hours' => 48,
      'max_concurrent_scans' => 2,
      'maximum_seconds' => 60,
    ];

4. Set daemon and socket timeouts below the application deadline. Match
   PHP upload and daemon stream, file and scan limits to the policy. Enable
   alerts for exceeded limits and encrypted archives. Bound archive depth,
   expanded bytes and file counts. A scanner can otherwise skip content.
5. Enable upload_guard, rebuild caches and check Reports → Status report.
   Test a harmless file and the standard EICAR test file on an isolated site.

A missing or invalid byte ceiling blocks new uploads. The maximum is 1 GiB.
Allowed signature age is 1–168 hours, concurrency is 1–4 and the time limit
is 1–110 seconds. The last three settings use the defaults above and are
clamped to those ranges. A late result is rejected when control returns.
The policy cannot interrupt a blocked socket. Each scan slot expires after
120 seconds. Keep transport limits comfortably below that lease.

## Additional scanners

The optional [Antivirus](https://www.drupal.org/project/antivirus) 2.x
integration is experimental. I tested its registry API at a0ed775 using
controlled scanner results. Evaluate the provider and its data handling
before sending files to it. Enable antivirus_core and configure the scanner
entities and their provider modules. Leave the main Antivirus validation
module off to avoid competing validators.

In settings.php, list the required scanner entity IDs with the
`antivirus:` prefix. For example, to require the default scanner plus an
entity with ID `secondary`, add this after configuring the byte limit.

    $settings['upload_guard']['scanners'] = ['clamav', 'antivirus:secondary'];

To use only a registry provider, list only its prefixed ID. Each selected
engine must be enabled and available. Empty lists, duplicate or missing IDs,
unknown outcomes, unchecked files and exceptions block acceptance. A failed
check stops the scan. The signature age setting applies to the built-in
ClamAV integration. Other providers must enforce their own update and
timeout policies. Do not select a provider that cannot meet site policy.

## Check readiness

With Drush 13, run **drush upload-guard:status**. I use the JSON result
and exit code in deployment checks. Exit 0 means the scanner checks and limits
passed and the expected validation subscriber is registered exactly once without
a competing Antivirus file constraint.
Exit 1 means a check failed. The report includes the effective limits and
the scanner_checks map, verified_storage and the optional delivery bridge
status. It does not scan a file.
If validation is unavailable, check for a missing subscriber or an additional
file constraint from Antivirus. The report leaves existing protections in
place. It cannot detect every custom upload handler or direct write.

Drupal cron logs readiness failures and recovery when the state changes.
Reports → Status report explains each check. I use a clean upload and the
EICAR test file in isolation to verify the complete path separately.

Trusted integrations can inject Drupal\upload_guard\Status and call report()
to obtain the same fixed fields. Keep operational data restricted to trusted
operators. The module registers no remote tools or public status endpoints.

## Coverage

With ClamAV enabled, I replace its validation subscriber and retain its
scanner service. Otherwise Upload Guard registers its own subscriber.
New, otherwise valid uploads require one clean result per configured engine.
Scheme exclusions and scannability exemptions do not bypass this policy.
The module adds no roles or permissions. Existing attachments can be edited
without rescanning them. Disabling the module restores ClamAV's subscriber.

The policy copies local input into a restricted temporary file outside
the web root, scans that copy and compares both files before returning.
Keep temporary storage private, writable and sized for concurrent scans.
Only an explicit clean verdict is accepted. Applications importing files can
call the upload_guard.policy service's inspect() method on a local temporary
file entity and proceed only when it returns NULL. Direct writes, remote
object storage, generated derivatives and changes after validation need
separate controls. No scanner detects every threat.

## Verified local storage

Enable `upload_guard_storage` on sites using core's upload handler and file
repository with local public, private or temporary storage. I tested forms,
JSON:API and REST uploads to document Media fields, and managed imports and
replacements through `file.repository` and its `writeData()` method.

I retain a private hard link to the read-only scan snapshot, verify its
digest at publication and publish with a hard link for new files or an
atomic rename for explicit replacement. The upload handler keeps core's
filename, validation, locking and collision decisions. Changes to the
original after inspection cannot change the bytes published. Use explicit
file destinations for imports. A refusal raises a file exception or returns
violations from the handler.

Use a private PHP temporary directory outside the web root on the same
filesystem as the destination. Only trusted processes should be able to
modify these directories. Confirm hard link and rename support. Test
configuration on a staging site before enabling this extension. Remote
destinations, linked directories, cross-device moves and nested uploads
are unsupported. Verify other service overrides before enabling it.

Core saves file entities after publication. A database failure may still
require reconciliation. Raw filesystem writes, existing file copies and
moves, derivatives and custom storage handlers need separate controls.
Avoid exposing uploads as executable content and retain normal access,
extension and file type checks.

## File Gate Upload Guard

Install drupal/file_gate separately and enable file_gate_upload_guard to
protect local private files on File Gate's mint and download routes. This
applies to every gate method on those routes. It does not change public
file delivery, internal grant APIs or other endpoints.

I check successful responses after File Gate authorization and before
release. Failed checks withhold the grant or download with HTTP 503.
A single-use grant may already have been consumed. File Gate's own audit
entry can precede a refusal, so review both logs. Each request requires a
fresh scan. The first approved response binds the file UUID to its digest.
Use a new file entity for replacement bytes. Review existing grants before
enabling this module because it cannot reconstruct earlier file versions.

Downloads stream a verified snapshot. Budget additional temporary space
for the response. Use local private storage without server sendfile
offloading. Deleting the file removes its binding. Uninstalling the bridge
removes all bindings. Keep the bridge enabled to retain this protection.

## Testing

Run tests/src with Drupal PHPUnit. With File Gate installed on Drupal 11.4+
also run tests/integration/DeliveryTest.php. The tests use controlled scanner
results, real Drupal validation events and File Gate controllers.

Maintained by [Jeremy Michael Cerda](https://www.drupal.org/u/jmcerda)
with [Wilkes & Liberty](https://wilkesliberty.com).
[Issue queue](https://www.drupal.org/project/issues/upload_guard).

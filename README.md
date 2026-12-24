# Upload Guard

I use Upload Guard to require a recent, clean ClamAV result for new files
that pass through Drupal file validation. It supports Drupal 10.3 and 11.
The optional File Gate integration runs on Drupal 11.4 or later within 11.x.

## Before enabling the module

1. Install drupal/upload_guard with Composer. It requires drupal/clamav ^2.1.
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

## Check readiness

With Drush 13, run **drush upload-guard:status**. I use the JSON result
and exit code in deployment checks. Exit 0 means the daemon and limits
passed and the expected validation subscriber is registered exactly once without
a competing Antivirus file constraint.
Exit 1 means a check failed. The report includes the effective limits and
whether the optional delivery bridge is enabled. It does not scan a file.
If validation is unavailable, check for a missing subscriber or an additional
file constraint from Antivirus. The report leaves existing protections in
place. It cannot detect every custom upload handler or direct write.

Trusted integrations can inject Drupal\upload_guard\Status and call report()
to obtain the same fixed fields. Keep operational data restricted to trusted
operators. The module registers no remote tools or public status endpoints.

## Coverage

I replace the ClamAV validation subscriber while retaining its scanner
service. New, otherwise valid uploads get one mandatory scan per validation.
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

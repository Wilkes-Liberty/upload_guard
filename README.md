# Upload Guard

By default, Upload Guard requires a clean result from every selected scanner when
Drupal validates a new file.
The optional [File Gate](https://www.drupal.org/project/file_gate) integration runs on Drupal 11.4 or later within 11.x.

## Core compatibility and upgrades

Use a supported Drupal 11 release for new sites. The base module still
declares compatibility with Drupal 10.3 and later 10.x releases for sites
in transition. [Drupal 10 has reached end of life](https://www.drupal.org/project/drupal/releases/10.6.24).
A fresh install on that branch can fail dependency resolution.

Back up the site, run database updates and rebuild caches. Confirm scanner
readiness and test a clean file in staging. Check that an unavailable
required scanner prevents the upload before reopening submissions. See the [change history](CHANGELOG.md).

## Site builder walkthrough

With core Help enabled, open **Help → Verifying upload and download protection**
(`/admin/help/topic/upload_guard.setup`). The walkthrough explains setup,
access and verification. The instructions below also work without Help.

## Choose which uploads to scan

Under **Configuration → Media → Upload Guard**, a user with
**Administer Upload Guard settings** can choose the scan scope.

- **All new files during Drupal validation** is the default on new sites
  and upgrades. Keep it for general upload protection.
- **Explicit integrations only** skips automatic scans during ordinary file
  validation. Drupal still applies its field rules. Upload Guard replaces
  the [ClamAV](https://www.drupal.org/project/clamav) validation listener,
  so that listener will also skip ordinary uploads. Review existing coverage
  before switching. The setting applies to all integrations that request
  checks, regardless of file extension, form or user.

For example, [3D Models](https://www.drupal.org/project/models_3d) can request
a scan of a scene archive and its parts while a document field continues
to use Drupal validation. With the scanner offline, confirm the scene import
fails and the document field still enforces its usual rules. Only use this
scope if other uploads can proceed without an automatic scan.

Both modes enforce explicit calls to `upload_guard.policy` and
`upload_guard.package`. Verified Storage still scans uploads and filesystem
writes when enabled. Do not enable it for an imports-only deployment.
An unchecked file never receives a clean verdict.

To lock this choice in `settings.php`, set
`$settings['upload_guard']['scan_scope'] = 'integrations';` or use
`'all'` to require automatic scanning. Missing or unrecognized values retain
automatic scanning. Remove the override to use the saved configuration.
Rebuild caches and check `scan_scope` in `drush upload-guard:status`.

## Package imports

Sites using [3D Models](https://www.drupal.org/project/models_3d) 2.2 or
another compatible importer can [choose a package policy](docs/package-policies.md).
Use an existing scanner, [run ClamAV on demand](docs/on-demand.md) or
authorize an exact ZIP after an independent scan. The policy applies to
one named integration. Administrators can review readiness and limits
under **Configuration → Media → Upload Guard**.

## Set limits in Drupal

1. Enable Upload Guard and configure a scanner on a test site. New protected
   uploads are blocked until you set a valid file size and every required
   scanner is ready.
2. Grant **Administer Upload Guard settings** to trusted operators. Open
   **Configuration → Media → Upload Guard** (`/admin/config/media/upload-guard`)
   or select **Configure** on the Extend page. The optional **View Upload
   Guard coverage** permission grants read access to a separate report.
3. Enter a whole number and choose a unit. For example, select **32** and
   **MiB** for a 32 MiB ceiling. Check the limits on the web server, PHP,
   scanner and upload field. The lowest limit applies.
4. Set how recently ClamAV must have updated its signatures, how many files
   can be scanned at once and how long each scan may take. Keep scanner and
   connection timeouts shorter than this deadline.
5. Select **Save configuration**. Review the live checks at the top of the
   page. Saving limits alone cannot make an unavailable scanner ready.
   Test both an accepted upload and a refused upload before deployment.

If you also administer [ClamAV](https://www.drupal.org/project/clamav),
select **Configure ClamAV** to open its separate settings. **Review upload
coverage** opens the optional report for people with permission to view it.

The form stores the size in bytes in `upload_guard.settings`. Export this
configuration through the site's normal deployment workflow. A new or
upgraded site starts with a stored ceiling of zero unless it already has
saved configuration. Existing server settings still apply.

Each value in `$settings['upload_guard']` takes precedence over the matching
Drupal configuration override, which in turn takes precedence over the saved
value. The form displays the effective limits and locks each managed value.
Saving another field keeps the underlying saved value unchanged. Before
removing an override, verify the value that will take effect, especially
the byte ceiling. A zero ceiling blocks protected uploads.

Required scanner IDs, connections, signature database paths and storage
permissions are managed separately. The form cannot exempt a user from
scanning or accept an unchecked file.

## Installation and upgrades

Sites using the default [ClamAV](https://www.drupal.org/project/clamav) 2.1 integration must keep the scanner
package installed. Earlier versions pulled it in automatically. If the site
does not already require it directly, add it to the root project before
updating the lock file. Run these commands from the Composer project root.

    composer require 'drupal/clamav:^2.1' --no-update
    composer update drupal/upload_guard drupal/clamav --minimal-changes
    drush updatedb -y
    drush cache:rebuild
    drush upload-guard:status

Review the lock diff before deployment. Keep existing compatible pins and
verify the scanner module is enabled. For a registry-only site, retain the
selected providers instead. If a previous update removed an enabled module,
restore its package before bootstrapping Drupal.

Verified Storage also checks Drupal filesystem writes when enabled. Test imports, scheduled jobs and deployment writes
in staging. Check size limits and destination schemes before rollout. Keep
the previous lock file and configuration for rollback. Enable
`upload_guard_rescan` to review files stored before scanning was enabled.
Neither optional storage module is enabled automatically by updating the
package.

Upload Guard can run independently of [File Gate](https://www.drupal.org/project/file_gate) and works with either the
ClamAV integration or the optional Antivirus scanner registry. A missing
provider blocks protected uploads. No scanner is selected automatically
when a required one fails.

## Default ClamAV policy

1. Install drupal/upload_guard and drupal/clamav ^2.1. Enable clamav.
2. Configure ClamAV to use a private TCP or Unix socket. Enable scanning,
   block unchecked files and run the daemon in UTC with signature updates.
3. Set the file size in Drupal after enabling the module, or manage limits
   in `settings.php`. This example locks all four limits and permits 32 MiB.

   ~~~php
   $settings['upload_guard'] = [
      'maximum_bytes' => 32 * 1024 * 1024,
      'signature_max_age_hours' => 48,
      'max_concurrent_scans' => 2,
      'maximum_seconds' => 60,
   ];
   ~~~

   If the daemon disables the `VERSION` command, you can enable it with
   `EnableVersionCommand true` in `clamd.conf`. To keep it disabled, set
   `$settings['upload_guard']['clamav_database_directory']` to the
   directory containing the daemon's signature databases. Drupal needs
   read access. Upload Guard checks the daily database first, then the
   main database. It skips symbolic links and blocks protected uploads
   if it cannot establish signature freshness.

4. Set daemon and socket timeouts below the application deadline. Match
   PHP upload and daemon stream, file and scan limits to the policy. Enable
   alerts for exceeded limits and encrypted archives. Bound archive depth,
   expanded bytes and file counts. A scanner can otherwise skip content.
5. Enable upload_guard and rebuild caches. If the server does not set the
   byte ceiling, set it under **Configuration → Media → Upload Guard**.
   Check **Reports → Status report**.
   Test a harmless file and the standard EICAR test file on an isolated site.

A missing or invalid byte ceiling blocks new uploads. The maximum is 1 GiB.
Allowed signature age is 1–168 hours, concurrency is 1–4 and the time limit
is 1–110 seconds. The last three settings use the defaults above and are
clamped to those ranges. A late result is rejected when control returns.
The policy cannot interrupt a blocked socket. Each scan slot expires after
120 seconds. Keep transport limits comfortably below that lease.

## Additional scanners

The optional [Antivirus](https://www.drupal.org/project/antivirus) 2.x
integration is experimental. Kernel tests exercise its registry API at
a0ed775 with controlled scanner results, including disabled, unavailable,
unknown, unchecked and infected outcomes. With a local `clamd` Unix socket,
a test plugin also scans a clean file and the EICAR test string through
the registry. Check how your chosen provider handles files and timeouts
before sending it any data. Enable `antivirus_core` and configure
the scanner entities and their provider modules. Leave the main Antivirus
validation module off to avoid competing validators.

To return to the default scanner, configure and enable ClamAV first.
Then remove the `scanners` key from `$settings['upload_guard']` and run
`drush upload-guard:status`. An empty array is an invalid selection and
blocks protected uploads. Uninstalling `antivirus_core` while a registry
ID is still selected also blocks those uploads.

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

With Drush 13, run `drush upload-guard:status`. Use the JSON result
and exit code to check a deployment. Exit 0 means the scanner checks and limits
passed and the expected validation subscriber is registered exactly once without
a competing Antivirus file constraint.
Exit 1 means a check failed. The report includes the effective limits and
the effective `scan_scope`, the `scanner_checks` map, `verified_storage`, `s3fs_enabled` and
`file_gate_enabled`. It does not scan a file.
If validation is unavailable, check for a missing subscriber or an additional
file constraint from Antivirus. The report leaves existing protections in
place. It cannot detect every custom upload handler or direct write.

Drupal cron logs readiness failures and recovery when the state changes.
Reports → Status report explains each check. Verify the complete upload
path on an isolated site with a clean file and the EICAR test file.

Trusted integrations can inject Drupal\upload_guard\Status and call report()
to obtain the same fixed fields. Keep operational data restricted to trusted
operators. The base module registers no remote tools or public status endpoints.

## Coverage

When ClamAV is enabled, Upload Guard replaces its validation subscriber
and keeps its scanner service. Otherwise Upload Guard registers its own subscriber.
New, otherwise valid uploads require one clean result per configured engine.
Scheme exclusions and scannability exemptions do not bypass this policy.
The module grants no permissions automatically. Existing attachments can be edited
without rescanning them. Enable `upload_guard_rescan` and run
`drush upload-guard:rescan --process` to review those files. The report
lists file ID, scheme, verdict, digest and scanner signature. Quarantine
is a separate command. Uninstalling Upload Guard restores ClamAV's
validation subscriber if ClamAV remains enabled.

Upload Guard copies local input into a restricted temporary file outside
the web root, scans that copy and compares both files before returning.
Keep temporary storage private, writable and sized for concurrent scans.
Only an explicit clean verdict is accepted. Applications importing files can
call the upload_guard.policy service's inspect() method on a local temporary
file entity and proceed only when it returns NULL. For writes, use the
verified storage service below. No scanner detects every threat.

### Inspect a private data package

Applications can inject `upload_guard.package` and call
`inspect($file, $validate, $previewDigest)`. Authorize the managed file and
its owner before each call. Keep intake under a private URI with downloads
denied. Install the PHP zip extension and configure protected PHP temporary
storage outside served directories. For private S3FS use the S3FS bridge.
Ordinary uploads do not invoke the package reader.

Omit the digest for a preview. The callback receives a map of relative
names to local read-only paths and the archive SHA-256. Validate all data formats,
references and geometry in the callback. Keep only the digest and safe
summary for confirmation. Never serve or execute entries. Paths expire when
the callback exits, including cancellation and failure. To confirm, repeat authorization and inspection with the stored digest. The service
returns the callback result and throws on failure. The caller owns managed
file retention, duplicate submission control and revision checks.

Use one standard ZIP without encryption or archive comments. Include glTF,
BIN, PNG and JPEG resources or SHP, SHX, DBF and PRJ with optional CPG. Use simple
ASCII names with one extension per file. The limits are 32 entries including
directories, four path components, 100 to 1 compression per file and 32 MiB
each for the ZIP and total expansion, subject to the smaller policy limit.
The aggregate deadline uses the configured scan time. Bound wrapper and
scanner timeouts separately. Allow space for staging and one scan copy.
Every package and member must receive a fresh clean verdict. The reader
checks paths, sizes, checksums and common active content signatures.
These checks do not replace format validation. Run large jobs in a bounded
queue worker and retain no temporary paths across requests.

#### Choose a profile for a trusted importer

An importer can pass a `Drupal\upload_guard\PackageProfile` as the fourth
argument to `inspect()`. Keep the profile in deployment code. Never let a
form, request parameter or ZIP member select the budget or permitted types.
Use the same profile for preview and confirmation.

For example, a model importer can limit its review to two mesh formats and
one named metadata file at the root.

    $profile = new \Drupal\upload_guard\PackageProfile(
      extensions: ['obj', 'stl'],
      metadata: ['settings.json'],
      entries: 48,
      depth: 6,
      archiveBytes: 32 * 1024 * 1024,
      expandedBytes: 48 * 1024 * 1024,
    );
    $summary = $inspector->inspect($file, $validate, $previewDigest, $profile);

Choose a subset of the default data extensions or include OBJ and STL.
JSON files are only permitted by exact root filename and have a 1 MiB
limit each. The callback must check the metadata schema, required files
and geometry, including any external references. Setting a profile does
not enable a format in another module or change any other import.

Limits cannot exceed 96 entries, eight path components, a 64 MiB ZIP and
96 MiB expanded. The site byte limit applies to both totals. To support the
48 MiB expansion in this example the site limit must be at least 48 MiB.
Confirm the corresponding scanner and temporary storage capacity first.
The same compression ratio, scan deadline and private handling apply.

## Verified storage

Enable `upload_guard_storage` to decorate `file.upload_handler`, including when another module has already replaced that service with its own handler, and to check Drupal filesystem writes. I tested forms,
JSON:API and REST uploads to document Media fields, and managed imports and
replacements through `file.repository` and its `writeData()` method.

Verified Storage keeps a private hard link to the read-only scan snapshot
and checks the digest again before publication. It publishes new files with
a hard link and replaces existing files with an atomic rename. The decorator keeps the inner handler's filename, validation, locking and
collision decisions. Changes to the original after inspection cannot change
the bytes published. Use explicit file destinations for imports. A refusal
raises a file exception or returns violations from the handler.

Use a private PHP temporary directory outside the web root on the same
filesystem as the destination. Only trusted processes should be able to
modify these directories. Confirm hard link and rename support. Test
configuration on a staging site before enabling this extension. Linked
destinations, cross-device local publication and nested uploads are
unsupported. Verify other service overrides before enabling it.

### Direct filesystem writes

The optional storage module decorates Drupal's file_system service. It
checks saveData(), copy(), move() and moveUploadedFile(). Managed
`writeData()` calls pass through the same service. Use explicit public,
private, temporary or translations URIs. Drupal Locale downloads pass
through the same scanner. Keep the local translation directory on the
same filesystem as PHP temporary storage. Bare paths must resolve inside local
storage roots. A move removes its local source only after publication.

For code using file_put_contents() or fwrite(), inject
\Drupal\upload_guard_storage\VerifiedWriter and pass bytes or an open
readable stream. This example writes a stream to private storage.

    $uri = $this->writer->write($stream, 'private://imports/report.csv');

The caller closes the stream. The writer reads from its current position.
It checks the size while staging outside the web root. Budget temporary
space for both the staged input and its scan snapshot. The default
collision policy renames. Request FileExists::Replace explicitly to replace.

PHP filesystem calls, shell jobs, direct SDK transfers and browser uploads
to presigned URLs bypass Drupal. Restrict storage permissions accordingly.
Route untrusted files to a private intake location and publish through the
writer. Keep files private until the scan succeeds.
Use normal extension, MIME, authorization and executable content controls.

### S3 File System

Install a supported [S3 File System](https://www.drupal.org/project/s3fs) release (at least 3.12) and an
AWS SDK that supports PutObject checksums and IfNoneMatch. Check
[SA-CONTRIB-2026-279](https://www.drupal.org/sa-contrib-2026-279).
Configure S3 File System before enabling `upload_guard_s3fs`.

    composer require 'drupal/s3fs:^3.12'
    drush en upload_guard_s3fs -y
    drush cache:rebuild
    drush upload-guard:status

The bridge uses the actual S3FS wrapper for s3:// and remapped public://
and private:// destinations. S3FS keeps its bucket, encryption, access,
prefix and metadata settings. The bridge adds the SHA-256 digest of the
inspected snapshot and requests a conditional write for new keys. Require
a backend that enforces both controls. Test a clean upload, a rejected
replacement, a collision with an uncached key and the stored checksum
in a separate bucket. The status command reports module activation only.

Copies from configured S3FS objects are staged locally and scanned again.
Remote moves are refused because removing the source safely requires
version-aware deletion. Use a separate authorized cleanup workflow.
Other remote wrappers require an implementation of RemoteStorageInterface
registered as upload_guard_storage.remote. The S3FS bridge supplies this
service. Unrecognized remote destinations fail closed.

Core saves file entities separately after publication. Database, metadata
or connection failures can require reconciliation. Verify object state
before retrying. Keep credentials and bucket identifiers out of exported
examples and grant only the storage permissions required for the site.

## File Gate Upload Guard

On Drupal 11.4 or later in the 11.x series, configure [File Gate](https://www.drupal.org/project/file_gate) for your
private file fields and enable the bridge on a test site.

~~~sh
composer require 'drupal/file_gate:^1.17.2'
drush en file_gate_upload_guard -y
~~~

[File Gate](https://www.drupal.org/project/file_gate) decides who can mint or redeem a grant. The bridge checks only
successful responses on its mint and download routes. A clean scan cannot
grant access, restore a revoked or expired link, or bypass [File Gate](https://www.drupal.org/project/file_gate)'s
keyed audit requirement. The bridge leaves public files, internal grant
APIs and other endpoints alone.

Each approved request requires a fresh scan. A failed inspection withholds
the grant or download with HTTP 503 and a private, non-cacheable response.
A single-use grant may already have been consumed. The first successful
check binds the file UUID to its digest. Use a new file entity for replacement
bytes. Review existing grants before enabling the bridge because it cannot
reconstruct earlier file versions.

[File Gate](https://www.drupal.org/project/file_gate) can record authorization before Upload Guard refuses a response.
To audit those refusals, explicitly enable
the [Audit Chain](https://www.drupal.org/project/audit_chain) integration.
See the [logging guide](modules/upload_guard_audit_chain/README.md).
Compare the two channels by file ID, operation and time. Multiple requests
for the same file can overlap. Neither log proves the client received bytes.

Downloads stream a verified snapshot. Budget additional temporary space
for the response. Use local private storage or enable upload_guard_s3fs for
an S3FS-backed private scheme. Keep the bucket private and disable
server sendfile offloading. Remote inspection requires a known object
size and reads the object into a bounded private snapshot. The bridge
refuses unsupported private storage and never issues a direct object URL.
Deleting the file removes its binding. Uninstalling the bridge
removes all bindings. Keep the bridge enabled to retain this protection.

## Choose an integration

Existing installations keep their current policy. Install the updated code,
run database updates and rebuild caches. Enable one integration at a time
on a test site. No new role grants, existing file scans or bucket changes
are automatic. Keep scanners running while disabling integrations and
drain pending work before removing a queue worker.

| Module | Use case | What to verify |
| --- | --- | --- |
| upload_guard_reports | Reports → Upload Guard coverage | Scan limits, validator conflicts, field destinations |
| upload_guard_storage | Core uploads and Drupal writes | Same-device publication and a storage probe |
| upload_guard_downloads | Core private downloads | Access denial, successful delivery and scanner outage |
| upload_guard_signed | Account-specific private links | Expiry, changed content and revoked access |
| upload_guard_quarantine | Deferred processing through cron | Isolated intake, queue latency, retries and cleanup |
| upload_guard_rescan | Review files stored before enablement | Report-only verdicts, resume after interrupt, explicit quarantine |
| upload_guard_flysystem | Imports from trusted mounts | Source authorization, exact size and collision refusal |
| upload_guard_s3fs | Verified S3 File System destinations | Private bucket policy, checksums and conditional creation |
| file_gate_upload_guard | [File Gate](https://www.drupal.org/project/file_gate) responses | Revocation, expiry, changed bytes and single-use behavior |

### Coverage and diagnostics

Enabling Upload Guard Reports also enables Upload Guard and its upload
validator. Configure the scanner and byte limit first. Give **View Upload
Guard coverage** only to trusted operators. The report at
`/admin/reports/upload-guard` shows the configured byte limit, ClamAV
signature age limit, concurrent scan slots and scan time limit. It lists
field destinations and shows whether the optional [Audit Chain](https://www.drupal.org/project/audit_chain)
logger is enabled. The coverage report lists which operations are recorded:
rejected uploads, withheld File Gate responses, package inspections,
verified-storage refusals, quarantine decisions and existing-file rescan
start and finish. Verify that events reach their destination separately.

The page shows the last result recorded by cron. Until cron runs, there
may be no result. Scanner availability and settings can change between
checks. Opening the report never contacts scanners or inspects user files.
Use **Reports → Status report** for a live check. Test custom writes and
direct download URLs separately.

Run the read-only status command first. With Verified Storage enabled,
the second command writes and removes one small random text file.

~~~sh
drush upload-guard:status
drush upload-guard:probe private
~~~

The probe accepts private, temporary, public or s3. Public tests can be
visible. An unsuccessful command reports the stage and random probe name.
Check the destination before cleanup. A versioned bucket may retain earlier
versions. If the scanner is ready but a local write fails, compare PHP and
Drush temporary directories, filesystem devices and hard link support.
For remote failures check credentials, the active wrapper and write policy.

### Private and signed downloads

Private Downloads checks successful core private file responses after
Drupal authorizes access. It serves the verified snapshot with private,
no-store caching. It returns the whole file without byte ranges. Failed
inspection returns 503. Test HEAD and GET with your proxies. Disable
offloading. Custom routes, public files and direct bucket URLs need their
own controls.

Signed Downloads adds a service for applications that need short-lived
links. Inject Drupal\upload_guard_signed\SignedDownload. For a saved
private file and the current signed-in account, request a two-minute link.

~~~php
$url = $issuer->issue($file, 120);
~~~

Use the returned Drupal URL in an uncacheable response. Keep links out of
analytics, shared caches and logs. Use HTTPS. The maximum is 900 seconds.
A link can be reused by that account until expiry. Redemption repeats core
download authorization and checks the inspected version. Issuing a link
does not revoke other authorized Drupal routes. This is a Drupal proxy,
so the client never needs storage credentials or a direct object URL.

### Deferred inspection

Set a dedicated absolute local directory owned by the PHP and queue user,
mode 0700, outside the web root and all served directories. Keep it on the
same private host or protected shared volume for every worker. Set a disk
quota and rate limit the calling endpoint. Never serve this directory.

~~~php
$settings['upload_guard_quarantine_directory'] = '/srv/private-intake';
~~~

Inject Drupal\upload_guard_quarantine\Quarantine into the authenticated
intake service. Authorize uploads, enforce type and size limits and supply
a readable stream. Close the stream in the caller.

~~~php
$id = $quarantine->submit($stream, $expectedBytes);
$decision = $quarantine->status($id);
~~~

Run cron or `drush queue:run upload_guard_quarantine`. If another worker
holds the lock, the queue delays the item for a later attempt. Pending files cannot
be downloaded through the module. Only approved results include a private
URI. The application must enforce ownership, validate the format, register
approved files if needed and manage their retention. Withheld results
include scanner outages. Investigate the cause and resubmit from a trusted
source. Unknown means missing or expired. Results expire after 24 hours.
Cron removes abandoned intake files older than a day. Reconcile approved
objects separately after interrupted writes. Do not remove the module
until the queue is empty and the directory has been reviewed.

### Flysystem imports

With Upload Guard Flysystem enabled, inject
Drupal\upload_guard_flysystem\FlysystemImport. For Flysystem 3 supply
a trusted reader and authorize the source key in the application.

~~~php
$uri = $importer->fromMount($reader, 'incoming/report.pdf', 'private://report.pdf');
~~~

On a site already using [Drupal Flysystem](https://www.drupal.org/project/flysystem), explicitly allow the source
scheme in settings.php and use the factory integration.

~~~php
$settings['upload_guard_flysystem_sources'] = ['archive'];
~~~

~~~php
$uri = $importer->copy('archive://incoming/report.pdf', 'private://report.pdf');
~~~

The destination must be a trusted, explicit filename on supported local
storage or S3FS. Imports require an exact readable length, refuse replacement
and leave the source intact. The adapter does not intercept direct Flysystem
writes. Review upstream package advisories before choosing a provider.

### Recipes

Every recipe enables Upload Guard and Upload Guard Reports, including
`coverage`. This activates validation for new uploads across the site.
Configure the required scanners and set `maximum_bytes` first. Protected
uploads fail if the byte limit is missing or invalid or if any required
scanner is unavailable.

Install the required packages with Composer. Choose one recipe and test
it on a disposable copy of the site. The table lists the modules each
recipe explicitly enables. Drupal also installs their dependencies.

| Recipe | Modules | What to check |
| --- | --- | --- |
| `coverage` | `upload_guard`, `upload_guard_reports` | Check scanner readiness and grant report access only to trusted operators. |
| `private` | `upload_guard`, `upload_guard_storage`, `upload_guard_downloads`, `upload_guard_reports` | Check verified writes and access to private downloads. |
| `media` | `media`, `upload_guard`, `upload_guard_reports` | Test a Media upload. |
| `webform` | `webform`, `upload_guard`, `upload_guard_reports` | Install [Webform](https://www.drupal.org/project/webform) first and test a file submission. |
| `api` | `jsonapi`, `upload_guard`, `upload_guard_reports` | Review entity access before enabling the additional JSON:API routes. |

From the Drupal web root, replace `private` with your chosen recipe.
Use the command that matches your Drupal version.

~~~sh
# Drupal 11.4 and later
php core/scripts/dr recipe:apply modules/contrib/upload_guard/recipes/private

# Earlier versions that support recipes
php core/scripts/drupal recipe modules/contrib/upload_guard/recipes/private
~~~

The recipes grant no permissions. Check `drush upload-guard:status` after
installation. Test a clean upload, a refused sample and a scanner outage
through the actual form or endpoint before accepting traffic.

## Testing

Run tests/src with Drupal PHPUnit. On Drupal 11.4+ with [File Gate](https://www.drupal.org/project/file_gate) 1.17.2
and ClamAV 2.1, also run tests/integration/DeliveryTest.php. With [Audit Chain](https://www.drupal.org/project/audit_chain)
1.14.2 installed, add tests/integration/DeliveryAuditTest.php and
modules/upload_guard_audit_chain/tests/src. These tests use controlled
scanner results, real Drupal validation events and [File Gate](https://www.drupal.org/project/file_gate) controllers.

With a local `clamd` Unix socket, kernel and functional tests scan a clean
file and the EICAR test string through HTML forms, Media, JSON:API,
[Webform](https://www.drupal.org/project/webform) and the
[Antivirus](https://www.drupal.org/project/antivirus) 2.x adapter.
Check skipped tests for missing dependencies, including the daemon,
Webform, [Tour](https://www.drupal.org/project/tour) and a separate
filesystem. Run the Playwright tests in `tests/playwright` against an
installed site to check keyboard navigation, the 320px layout and the
coverage tour in Claro.

## Optional audit logging and governed reads

Both integrations are off by default. Review permissions and privacy before
enabling either one. Neither assigns permissions to roles.

- Record rejected uploads and withheld [File Gate](https://www.drupal.org/project/file_gate)
  responses with [Audit Chain](https://www.drupal.org/project/audit_chain).
  The [logging guide](modules/upload_guard_audit_chain/README.md) explains
  what each record contains and how to verify it.
- Check current scanner readiness and validator wiring through the
  [Drupal MCP Connector](https://www.npmjs.com/package/drupal-mcp-connector).
  The [read-only tool](modules/upload_guard_mcp/README.md) requires
  [MCP Sentinel](https://www.drupal.org/project/mcp_sentinel), a verified
  identity, explicit read permissions and a tool mapping for the site.

## Maintainer

Maintained by [Jeremy Michael Cerda](https://www.drupal.org/u/jmcerda)
with [Wilkes & Liberty](https://wilkesliberty.com).
[Issue queue](https://git.drupalcode.org/project/upload_guard/-/work_items).

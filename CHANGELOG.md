# Upload Guard changes

## 1.2.0

[Issue 14](https://git.drupalcode.org/project/upload_guard/-/work_items/14)
adds [package policies](docs/package-policies.md) for compatible importers.
Operators can select live providers, start a local scanner on demand or
accept time-limited approvals for independently scanned ZIPs. Existing
validation settings remain in effect on upgrade. Rebuild caches and check
the status report before enabling a new policy.

## 1.1.0

[Issue 13](https://git.drupalcode.org/project/upload_guard/-/work_items/13)
adds a [scan scope setting](README.md#choose-which-uploads-to-scan).
New and upgraded sites keep automatic scanning. A trusted administrator
can limit checks to explicit integrations. Verified storage still scans its
writes. Run database updates, rebuild caches and check the effective scope
before testing uploads with the scanner online and offline.

## 1.0.0

[Upload Guard](https://www.drupal.org/project/upload_guard) checks new
uploads against the site's required scanners. A missing verdict, stale
signatures or an unavailable scanner blocks the upload. Existing files
need a separate [rescan](modules/upload_guard_rescan/README.md).

The coverage report wraps long operation names and field identifiers on
narrow screens so administrators can read every column without scrolling
the page sideways.

### Upgrade and verify

- If you use the default [ClamAV](https://www.drupal.org/project/clamav)
  integration, keep `drupal/clamav:^2.1` in the site's Composer requirements.
  Follow the [upgrade instructions](README.md#installation-and-upgrades)
  before updating the lock file.
- Run Drupal database updates and rebuild caches. The update for sites
  predating beta4 creates a zero byte limit when no configuration exists.
  Check the effective limit and any server overrides before accepting
  uploads. A zero limit blocks uploads.
- On a test site, check [scanner readiness](README.md#check-readiness)
  and verify both acceptance and refusal through each enabled upload path.
  Review the scope of [verified storage](README.md#verified-storage)
  before enabling additional protections. No new permissions are granted.

## [1.0.0-beta4](https://www.drupal.org/project/upload_guard/releases/1.0.0-beta4)

Released 2026-12-29.

Administrators can now set upload limits and check scanner readiness at
**Configuration → Media → Upload Guard**. Run database updates, rebuild
caches and grant **Administer Upload Guard settings** to trusted operators.
Existing server settings take precedence. Protected uploads still require
an explicit file size limit and a clean result from every required scanner.

## [1.0.0-beta3](https://www.drupal.org/project/upload_guard/releases/1.0.0-beta3)

Released 2026-12-29.

Verified Storage now works with Drupal 10 JSON:API controllers that require
the core upload handler class. The decorated service still passes uploads
through the configured handler before publishing the verified snapshot.

Importers can now set a ZIP profile in code for workflows that need OBJ or
STL parts and named JSON files. The default file types and limits stay the
same. A profile cannot override the site's upload limit. Importers must use
the same profile when previewing and confirming a package and validate each
file's format.

## 1.0.0-beta2

Released 2026-12-29.

Optional Upload Guard Rescan reviews managed files that were stored before
the scanner policy was enabled. Runs are report-only by default and resume
from the last completed file ID up to the highest ID captured when the run
started. Files stored after that ceiling are left for a later run.
Quarantine is a separate Drush command and permission. A scanner outage is
recorded as unchecked. A batch holds the run lock for every file in that
batch, a reset refuses while that lock is held, and a quarantine retry
removes a leftover public copy after the private URI was already saved.
Temporary symlinks are recorded as unchecked.
`drush upload-guard:rescan --process` retries when scan slots are busy or
another process holds the run lock. [Audit Chain](https://www.drupal.org/project/audit_chain) records `rescan_started`
and `rescan_finished` with verdict counts when that bridge is present. A
logging failure leaves the rescan result in place.

The [Audit Chain](https://www.drupal.org/project/audit_chain) bridge also records private package inspections,
verified-storage refusals and quarantine decisions. Entries omit
filenames, paths, digests and scanner output. A logging failure leaves
the original decision in place.

Verified Storage now decorates `file.upload_handler` instead of replacing its
class, so it installs next to modules that already replaced that service.
Uploads through form widgets and JSON:API work with it on Drupal 11.1 and
later. When the scanner is unavailable, the upload is refused with a message
that says so.

The Help pages for Upload Guard and Upload Guard Reports work again, and core
command-line versions of the module's commands are available.

Rebuild Drupal caches after updating. There are no database updates for
existing modules. Upload Guard Rescan is a new optional submodule with its
own permissions.

## 1.0.0-beta1

When the [ClamAV](https://www.drupal.org/project/clamav) daemon disables
its `VERSION` command, Upload Guard can read signature dates from a local
database directory. See the
[ClamAV settings](README.md#default-clamav-policy). If another worker
holds the quarantine lock, the queue retries the item later.

The coverage report lists writes this module does not intercept and
flags failures from the last cron check without contacting scanners.
The optional [Tour](https://www.drupal.org/project/tour) explains scan
limits. The [coverage recipe](README.md#recipes) enables both upload
validation and reporting. Configure a scanner and byte limit before
applying it.

Tests cover unavailable scanners, busy scan slots, verdicts tied to file
contents, public storage and Flysystem collisions. They also distinguish
[File Gate](https://www.drupal.org/project/file_gate)
access denials from scan failures.

The new tests can exercise a local [ClamAV](https://www.drupal.org/project/clamav) daemon, the
[Antivirus](https://www.drupal.org/project/antivirus) adapter,
[Webform](https://www.drupal.org/project/webform) submissions and the
coverage tour in Claro. They also check recipe installation and recovery
after an interrupted quarantine job.

Before a stable release, verify your scanners, S3 access policies,
[Drupal MCP Connector](https://www.npmjs.com/package/drupal-mcp-connector)
sessions, delivery through your CDN, keyboard access and Drupal.org packaging. See [issue #8](https://git.drupalcode.org/project/upload_guard/-/work_items/8).

Rebuild Drupal caches after updating. No new permissions are granted.

## 1.0.0-alpha3

The coverage report shows the effective [ClamAV](https://www.drupal.org/project/clamav) signature age limit, scan
time limit and number of concurrent scans. It lists the last readiness result
recorded by cron and shows whether rejection logging is enabled.
Opening the report does not contact scanners. For a live check, open
**Reports → Status report** or run `drush upload-guard:status`.

Rebuild Drupal caches after updating. No new permissions or configuration
are required. See [issue #7](https://git.drupalcode.org/project/upload_guard/-/work_items/7) for the remaining work.

## 1.0.0-alpha2

Upload Guard checks staged uploads, storage writes and private downloads.
The optional [File Gate](https://www.drupal.org/project/file_gate) integration
checks scanner policy after authorization. Sites can also log rejected
uploads and withheld downloads.

Two optional features are available on Drupal 11.4 and later in the 11.x
series. The read-only tool uses [MCP Sentinel](https://www.drupal.org/project/mcp_sentinel)
and works with the [Drupal MCP Connector](https://www.npmjs.com/package/drupal-mcp-connector).
The [Audit Chain](https://www.drupal.org/project/audit_chain) integration runs
independently. Both are off by default. See the [setup instructions](README.md).

### Upgrading from alpha1

Back up the site and test the upgrade on a copy. Run the normal Drupal
database updates and rebuild caches. Review any new permissions before
assigning them. No additional feature needs to be enabled on upgrade.

Keep scanner enforcement and storage adapters aligned with the existing site policy. Verify signature freshness, rejection, retention and delivery in staging.

Keep matching snapshots of the database and code so you can roll back
this prerelease. Remove references to optional features and uninstall
their modules before removing the code.

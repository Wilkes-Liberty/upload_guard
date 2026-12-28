# Upload Guard changes

## 1.0.0-rc1 (candidate)

Local ClamAV unix-socket scans, quarantine crash recovery, recipe apply,
Webform UI, Claro Tour coverage and Antivirus 2.x adapter checks are now
exercised against real packages and a local clamd. Signature freshness can
read a configured CVD directory when the daemon VERSION command is disabled.
A held quarantine lock delays the queue item instead of dropping it.

This candidate is not a stable tag. Target S3 IAM, live Drupal MCP Connector
sessions, production CDN hosts and Drupal.org packaging remain external.
See [issue #8](https://git.drupalcode.org/project/upload_guard/-/work_items/8).

Rebuild Drupal caches after updating. No new permissions are granted.

## 1.0.0-beta1 (candidate)

The coverage report lists writes this module does not intercept and announces
an unavailable last cron result without contacting scanners. An optional Tour
and a coverage recipe are packaged. Kernel tests cover disabled and
unreachable scanners, busy scan slots, content-bound verdicts, public
publication, Flysystem collisions, File Gate authorization versus scan
refusals, quarantine worker loss and recipe manifests.

This candidate is not a stable tag. Live ClamAV daemons, target S3 IAM,
[Drupal MCP Connector](https://www.npmjs.com/package/drupal-mcp-connector)
sessions, Webform UI, keyboard accessibility and Drupal.org packaging remain
unperformed. See [issue #8](https://git.drupalcode.org/project/upload_guard/-/work_items/8).

Rebuild Drupal caches after updating. No new permissions are granted.

## 1.0.0-alpha3

The coverage report shows the effective ClamAV signature age limit, scan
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

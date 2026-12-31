# Package checks for occasional and high-volume imports

Use this guide with [Upload Guard 1.2](https://www.drupal.org/project/upload_guard/releases/1.2.0)
and a compatible importer such as [3D Models 2.2](https://www.drupal.org/project/models_3d/releases/2.2.0).
The site operator chooses one policy for each integration. Editors cannot
change the policy or approve a file by adding a manifest to the ZIP.

| Choose | When it fits | What the server needs |
| --- | --- | --- |
| Live checks | Editors regularly upload new packages | An existing [ClamAV](https://www.drupal.org/project/clamav) service or configured [Antivirus](https://www.drupal.org/project/antivirus) providers |
| [On-demand checks](on-demand.md) | Imports are occasional and the host can run a local program | ClamAV tools, current signatures, private temporary space and enough CPU and memory for each batch |
| Independent review | An operator can approve specific, infrequently changed ZIPs | A trusted process to scan the complete ZIP and its contents, approve it and renew or revoke each record |

## Before you choose

New and upgraded sites keep their current scanner and validation settings.
Without a package policy the importer uses the default live checks. For a
separate policy, review [scan coverage](../README.md#choose-which-uploads-to-scan)
first. These examples use **Explicit integrations only**. This changes
automatic scanning across the site. Do not select it if other uploads
require automatic protection. Calls to the ordinary file scanner and
Verified Storage still need a live provider.

Use **Configuration → Media → Upload Guard** to review the active policy
and set limits. Only site operators with access to trusted server settings
can change package bindings. A Drupal administrator can manage unlocked
limits with **Administer Upload Guard settings**. Use the same settings on
every web and command-line host. Rebuild caches after changes.

## Connect an existing service

For the default private ClamAV daemon, follow the
[connection instructions](../README.md#default-clamav-policy).
For a specific provider, install the optional Antivirus registry and
[configure its scanner entities](../README.md#additional-scanners). Use
their actual machine names. A vendor endpoint needs a compatible plugin.
Check where it sends files, how it reports failures and how it handles
archive limits before using it with private content.

```php
$settings['upload_guard']['scan_scope'] = 'integrations';
$settings['upload_guard']['package_policies']['models_3d_scene'] = [
  'mode' => 'live',
  'scanners' => ['antivirus:corporate'],
];
```

Use `clamav` for the direct Drupal integration. You can require several
providers. Every selected provider must explicitly accept the archive and
each nonempty member. An unavailable provider or an unknown verdict stops
the import. There is no automatic switch to a different policy.

## Accept independently reviewed ZIPs

1. A reviewer scans the complete archive and each nonempty member in a
   controlled workspace with current signatures. Reject incomplete scans,
   unreadable or encrypted entries, scanner errors and exceeded limits.
   Record the clean report, scanner version and signature dates privately.
2. Calculate the SHA-256 digest of the exact ZIP that passed. Use
   `shasum -a 256 file.zip` or an equivalent tool. The digest identifies
   the bytes. It cannot establish whether a file is safe.
3. An authorized operator verifies the evidence and sets the list below
   outside the upload workflow. Keep the approval process independent of
   the uploader. Use nonsecret reviewer and evidence references. Never
   accept a record from the submitted archive or a request parameter.
4. Give import access only to trusted editors. For 3D scenes, review the
   **Import and assemble 3D scenes** permission and Media create and edit access.
   Test a matching ZIP, a changed copy and an expired record in staging.

```php
$settings['upload_guard']['scan_scope'] = 'integrations';
$settings['upload_guard']['package_policies']['models_3d_scene'] = [
  'mode' => 'approved',
  'approvals' => json_decode((string) getenv('APPROVED_SCENE_ZIPS'), TRUE, 4),
];
```

Supply a JSON array with one to sixteen distinct records. Each record has
exactly six fields.

| Field | Required value |
| --- | --- |
| `sha256` | 64 lowercase hexadecimal characters for the original ZIP |
| `verdict` | The string `clean` |
| `scanned_at` | Actual scan time as an integer Unix timestamp in seconds |
| `expires_at` | A future integer Unix timestamp at most 90 days after scanning |
| `reviewer` | Nonsecret reviewer reference, 1–120 printable ASCII characters |
| `evidence` | Nonsecret reference to the scan record, with the same limits |

A missing, duplicate, expired or malformed record blocks the entire list.
Use fixed timestamps. Never generate a new expiration time at request time.
Renew after another independent scan or remove the record. Changing even
one byte requires a new review. An approval for an original archive does
not cover a generated export or a newly assembled package.

These checks govern new imports and saves. To withdraw previously published
content, unpublish it and check all placements separately.

## Verify and troubleshoot

Run `drush upload-guard:status`. Check `package_policies` for the integration
name, mode and readiness. The separate `scanner_ready` flag describes the
default live scanner. A package-only site can accept approved imports while
that flag is false. Test the actual editor workflow to verify that the
selected provider can handle a representative package.

Integrators call `upload_guard.packages` with a fixed server-defined scope.
The trusted reader must pass an immutable local copy of the archive to the
callback first, then each nonempty member of that same archive. Enforce
size, path, format and integrity checks independently. Return the archive
SHA-256 as `digest`. Store or publish results only after the service returns.
Repeat the check on save. See the
[scene reader](https://git.drupalcode.org/project/models_3d/-/blob/2.2.0/modules/models_3d_scene/src/ScenePolicy.php)
for an example.

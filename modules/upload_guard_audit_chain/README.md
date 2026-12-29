# Upload Guard Audit Chain

On Drupal 11.4 or later in the 11.x series, install [Audit Chain](https://www.drupal.org/project/audit_chain) and enable
the integration only on sites approved to record the events below.

~~~sh
composer require 'drupal/audit_chain:^1.14.2'
drush en upload_guard_audit_chain -y
~~~

## Rejected uploads

After [Upload Guard](../../README.md) checks a new file, the listener adds one entry to the channel
`upload_guard` with operation `validation_rejected` when a new file validation
contains the code `upload_guard.rejected`. A refusal can mean that a scanner
was unavailable. The entry alone cannot establish that malware was present.

This entry contains no file metadata.
Successful validations, ordinary field errors, existing file references,
and access checks create no validation entries. A retry that triggers a new rejected
validation can produce another entry.

## Package inspections

`inspect()` on `upload_guard.package` adds one entry per call on channel
`upload_guard`. Look for `package_accepted` or `package_refused`. The metadata
stores only the verdict, policy id `upload_guard.package`, storage scheme and
a coarse size bucket. When the managed file has an internal ID, the bridge
sends entity type `file` and that ID. Member scans during the same call do
not add extra entries.

## Verified storage refusals

A `FileWriteException` from Verified Storage `write()` or `inspectPrivate()`
adds one `storage_refused` entry. Collision errors that only report an existing
destination are not recorded. Metadata is the verdict `refused`, policy id
`upload_guard.storage`, scheme and size bucket. There is no file entity on
this path, so those columns stay empty.

## Quarantine decisions

When a queued inspection leaves the pending state, the bridge adds one
`quarantine_approved` or `quarantine_withheld` entry. Duplicate deliveries of
an already decided item add nothing. Metadata is the verdict, policy id
`upload_guard.quarantine`, scheme `private` and size bucket. The opaque
tracking identifier is not stored.

## Existing file rescan

When [Upload Guard Rescan](../upload_guard_rescan/README.md) is also
enabled, a run adds `rescan_started` when the inventory begins and
`rescan_finished` when it reaches the captured file ID ceiling. Both
operations use channel `upload_guard`. Finish metadata stores only the
`clean`, `rejected` and `unchecked` counts. Entries omit file IDs, paths,
digests and scanner output. A logging failure leaves the rescan result
in place.

## Withheld File Gate responses

Sites that also enable [File Gate Upload Guard](../../README.md#file-gate-upload-guard)
record a separate refusal when [File Gate](https://www.drupal.org/project/file_gate) authorizes a response that Upload
Guard then withholds. Enabling [Audit Chain](https://www.drupal.org/project/audit_chain) alone does not turn this on.
The channel is `upload_guard`. Look for `file_gate_mint_withheld` or
`file_gate_download_withheld`. When the bridge resolves a file, it sends
only the entity type `file` and internal numeric file ID. These correspond
to the upstream [File Gate](https://www.drupal.org/project/file_gate) authorization record. If the bridge cannot identify the file, both fields stay empty. [File Gate](https://www.drupal.org/project/file_gate) retains its own audit policy and fields.

The bridge adds no entry for a successful scan or an upstream refusal.
It grants no access and cannot restore a consumed grant. Neither log confirms that the client received the file.

## Privacy and failure handling

Upload Guard sends no filenames, paths, file contents, digests, grant
parameters, scanner output or violation text. [Audit Chain](https://www.drupal.org/project/audit_chain) adds its own
time, account and request fields, including IP address and user agent
when available. Review access, retention, signing keys, encryption and
forwarding settings before enabling the module. The integration adds
no permissions or public endpoints.

If logging fails, the original decision stands. The module attempts
to log a generic error on `upload_guard_audit_chain` for validation,
package, storage and quarantine events, or
`file_gate_upload_guard` for delivery. Rescan records its own error on
`upload_guard_rescan` when the bridge cannot write.
There is no retry queue. A surrounding database rollback can also remove an
entry. The integration uses the site's ordinary [Audit Chain](https://www.drupal.org/project/audit_chain) signing policy.

On a disposable site, check a clean file and a scanner outage. Confirm the
listed operations add one entry each on this channel, then verify the chain.
Uninstall
`upload_guard_audit_chain` to stop recording new entries. Leave [Audit Chain](https://www.drupal.org/project/audit_chain)
installed to keep its existing evidence. Removing the audit integration
leaves the delivery bridge and its file bindings in place.

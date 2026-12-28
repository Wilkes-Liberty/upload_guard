# Upload Guard Audit Chain

On Drupal 11.4 or later in the 11.x series, install [Audit Chain](https://www.drupal.org/project/audit_chain) and enable
the integration only on sites approved to record the events below.

~~~sh
composer require 'drupal/audit_chain:^1.14.2'
drush en upload_guard_audit_chain -y
~~~

## Rejected uploads

The listener runs after Upload Guard. It appends one entry to channel
`upload_guard` with operation `validation_rejected` when a new file validation
contains the code `upload_guard.rejected`. A refusal can mean that a scanner
was unavailable. The entry alone cannot establish that malware was present.

This entry contains no file metadata.
Successful validations, ordinary field errors, existing file references,
and access checks create no validation entries. Direct storage writes,
private package inspections and other operations outside the file validation
event are outside this integration. A retry that triggers a new rejected
validation can produce another entry.

## Withheld File Gate responses

Sites that also enable [File Gate Upload Guard](../../README.md#file-gate-upload-guard)
record a separate refusal when [File Gate](https://www.drupal.org/project/file_gate) authorizes a response that Upload
Guard then withholds. Enabling [Audit Chain](https://www.drupal.org/project/audit_chain) alone does not turn this on.
The channel is `upload_guard`. Look for `file_gate_mint_withheld` or
`file_gate_download_withheld`. When the bridge resolves a file, it sends
only the entity type `file` and internal numeric file ID. These correspond
to the upstream [File Gate](https://www.drupal.org/project/file_gate) authorization record. An unresolvable response
leaves both fields empty. [File Gate](https://www.drupal.org/project/file_gate) retains its own audit policy and fields.

The bridge adds no entry for a successful scan or an upstream refusal.
It grants no access and cannot restore a consumed grant. Neither this
integration nor [File Gate](https://www.drupal.org/project/file_gate)'s authorization log confirms receipt of bytes.

## Privacy and failure handling

Upload Guard sends no filenames, paths, file contents, digests, grant
parameters, scanner output or violation text. [Audit Chain](https://www.drupal.org/project/audit_chain) adds its own
time, account and request fields, including IP address and user agent
when available. Review access, retention, signing keys, encryption and
forwarding settings before enabling the module. The integration adds
no permissions or public endpoints.

If the audit append fails, the original rejection stands. The module attempts
to log a generic error on `upload_guard_audit_chain` for validation or
`file_gate_upload_guard` for delivery.
There is no retry queue. A surrounding database rollback can also remove an
entry. The integration uses the site's ordinary [Audit Chain](https://www.drupal.org/project/audit_chain) signing policy.

On a disposable site, check a clean file and a scanner outage. Confirm only
refusals add entries on this channel, then verify the chain. Uninstall
`upload_guard_audit_chain` to stop recording new entries. Leave [Audit Chain](https://www.drupal.org/project/audit_chain)
installed to keep its existing evidence. Removing the audit integration
leaves the delivery bridge and its file bindings in place.

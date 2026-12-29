# Upload Guard Rescan

Enable this optional module when a site already has managed files that were
never scanned. New uploads stay under the base module. Existing attachments
are unchanged until an operator starts a rescan.

## Review existing files

Configure scanners and `maximum_bytes` first. Then:

```sh
drush en upload_guard_rescan -y
drush upload-guard:rescan --process
```

Each file is copied into the same inspection path as a new upload. The
command prints file ID, scheme, verdict, digest and scanner signature.
It does not print paths or file contents. Report-only runs do not move,
rewrite or delete files.

An interrupted run keeps its file ID cursor and the highest ID captured
when the run started. Files stored after that ceiling are left for a later
run. Run the command again without `--reset` to continue. `--reset`
discards the cursor and previous verdicts. A reset or a new batch does not
start while another process holds the run lock. `--process` waits and
retries when that lock is held or scan slots are busy.

A scanner outage is recorded as `unchecked`. Only an explicit clean scan is
`clean`. The standard EICAR test file is `rejected`.

Cron can drain `upload_guard_rescan` after `drush upload-guard:rescan`
queues the first batch.

## Quarantine

Moving rejected files is a separate action:

```sh
drush upload-guard:rescan-quarantine
```

Grant **Quarantine files rejected by Upload Guard rescan** only to trusted
operators. The report permission cannot quarantine files. Private file
storage must be configured before this command runs.

## Reports and help

With **View Upload Guard rescan results**, open
**Reports → Upload Guard rescan**. When Upload Guard Reports is also
enabled, the page appears as a tab next to coverage. Opening the page
does not contact scanners.

Uninstalling the module removes its state, verdicts and queue. Existing
files stay where they are.

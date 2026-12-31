# Scan a package with ClamAV on demand

Choose this mode when a site imports packages occasionally and can run
[ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html) on each
application host. Upload Guard runs the local `clamscan` command once per
inspection. That process loads signatures, checks the archive and every
nonempty member the integration submits, then exits. Previewing and saving
can each trigger a new inspection. A site with frequent imports may prefer a
running scanner to avoid loading the signature database for each inspection.

## Prepare the host

- Install a supported ClamAV release with `clamscan` and the standard virus
  databases. The command has been tested with ClamAV 1.4.7 on Linux. The
  [Drupal ClamAV module](https://www.drupal.org/project/clamav) is optional
  for this mode.
- Use [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html)
  or an approved update service to refresh signatures on every host. Keep
  the program and database outside the web root. Allow the PHP account to
  execute the program and read the database. Reserve write access for the
  installer and updater.
- Allow PHP to start, monitor and terminate local processes. Use a writable
  PHP temporary directory outside the web root. Account for one private copy
  of the ZIP, its expanded members and ClamAV scratch space per active scan.
  Check memory and CPU usage with a representative package before increasing
  concurrency.

## Configure a package integration

In **Configuration → Media → Upload Guard**, a user with **Administer Upload
Guard settings** can review the scan scope, byte limit, signature age,
timeout and concurrent scan limit. Select **Explicit integrations only** if
the site permits ordinary uploads without automatic Upload Guard checks.
This setting affects the whole site. Review [scan coverage](../README.md)
before changing it.

The following `settings.php` example locks the scope and configures
[3D Models](https://www.drupal.org/project/models_3d) scene imports. Supply
absolute paths without symbolic links. Keep these settings under deployment
control and out of upload forms and package manifests.

```php
$settings['upload_guard']['scan_scope'] = 'integrations';
$settings['upload_guard']['package_policies']['models_3d_scene'] = [
  'mode' => 'on_demand',
  'executable' => '/usr/bin/clamscan',
  'database' => '/var/lib/clamav',
];
```

The byte limit applies separately to the archive and to the combined size
of the expanded members. The batch accepts up to 1,024 members. The
integration can impose smaller limits. The time budget covers staging,
scanning and checking the scanned bytes. Set application and proxy timeouts
long enough to return an import error to the editor.

## Check the result

1. Rebuild caches and review the package policy on the Upload Guard settings
   page. Readiness checks the local paths, process support, temporary
   storage and the build time in the daily signature database. It does not
   launch a scan.
2. In a test environment, preview and save a known clean package. Confirm
   that every host can complete an inspection within the allotted time.
3. Temporarily point the test policy at an unavailable executable. Confirm
   that the import stops. Restore the path and repeat the clean import.

Upload Guard requires a successful exit and a clean result for every file.
A detection, warning, missing result, changed copy, stale signature database
or timeout blocks the import. Upload Guard removes the temporary copies when
the inspection ends. If imports fail, check the signature updater, the PHP
account's permissions and the host's resource limits. Keep scanner output
and private filenames out of public error reports.

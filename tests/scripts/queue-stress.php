<?php

/**
 * @file
 * Runs parallel quarantine workers against an installed site.
 *
 * Usage from a Composer Drupal root:
 * php web/modules/contrib/upload_guard/tests/scripts/queue-stress.php.
 */

declare(strict_types=1);

use Symfony\Component\Process\Process;

$autoloader = NULL;
$search = [];
$dir = getcwd();
for ($i = 0; $i < 8 && $dir && $dir !== '/'; $i++) {
  $search[] = $dir . '/vendor/autoload.php';
  $dir = dirname($dir);
}
$search[] = dirname(__DIR__, 6) . '/vendor/autoload.php';
$search[] = dirname(__DIR__, 5) . '/vendor/autoload.php';
foreach (array_unique($search) as $file) {
  if (is_file($file)) {
    $autoloader = $file;
    break;
  }
}
if (!$autoloader) {
  fwrite(STDERR, "Run this script from an installed Drupal site.\n");
  exit(2);
}

require $autoloader;
chdir(dirname($autoloader, 2));
$drush = 'vendor/bin/drush';
if (!is_file($drush)) {
  fwrite(STDERR, "Drush is required.\n");
  exit(2);
}

$submit = new Process([$drush, 'php:eval', <<<'PHP'
$service = \Drupal::service(\Drupal\upload_guard_quarantine\Quarantine::class);
$ids = [];
for ($i = 0; $i < 8; $i++) {
  $stream = fopen('php://temp', 'w+b');
  fwrite($stream, 'stress' . $i);
  rewind($stream);
  $ids[] = $service->submit($stream);
  fclose($stream);
}
echo implode(',', $ids);
PHP
]);
$submit->setTimeout(120);
$submit->mustRun();
$ids = array_filter(explode(',', trim($submit->getOutput())));
if (count($ids) < 8) {
  fwrite(STDERR, "Could not queue submissions.\n");
  exit(1);
}

$workers = [];
for ($i = 0; $i < 3; $i++) {
  $worker = new Process([$drush, 'queue:run', 'upload_guard_quarantine', '--time-limit=60']);
  $worker->start();
  $workers[] = $worker;
}
$killed = array_pop($workers);
usleep(200000);
$killed->stop(0, 9);

$rss = [];
foreach ($workers as $worker) {
  $pid = $worker->getPid();
  if ($pid && is_readable("/proc/$pid/status")) {
    $status = file_get_contents("/proc/$pid/status");
    if (preg_match('/VmRSS:\s+(\d+)/', (string) $status, $matches)) {
      $rss[] = (int) $matches[1];
    }
  }
  $worker->wait();
}

$check = new Process([
  $drush,
  'php:eval',
  'echo \Drupal::service(\Drupal\Core\Queue\QueueFactory::class)->get("upload_guard_quarantine", TRUE)->numberOfItems();',
]);
$check->mustRun();
$depth = (int) trim($check->getOutput());
foreach ($rss as $kb) {
  if ($kb > 512 * 1024) {
    fwrite(STDERR, "Worker RSS {$kb} kB exceeded the bound.\n");
    exit(1);
  }
}
echo json_encode([
  'workers' => 3,
  'queued' => count($ids),
  'remaining' => $depth,
  'rss_kb' => $rss,
], JSON_THROW_ON_ERROR) . PHP_EOL;
exit($depth === 0 ? 0 : 1);

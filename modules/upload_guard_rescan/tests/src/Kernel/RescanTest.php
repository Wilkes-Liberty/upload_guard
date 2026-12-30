<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard_rescan\Kernel;

use Drupal\clamav\Scanner;
use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Queue\DelayedRequeueException;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Session\AnonymousUserSession;
use Drupal\file\Entity\File;
use Drupal\file\FileInterface;
use Drupal\Tests\upload_guard\Kernel\GuardTestBase;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\upload_guard_rescan\Plugin\QueueWorker\Inspect;
use Drupal\upload_guard_rescan\Rescan;
use Drupal\upload_guard_rescan\RescanReport;
use Drupal\user\Entity\User;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\CssSelector\CssSelectorConverter;
use Symfony\Component\Yaml\Yaml;

/**
 * Failure-mode coverage for existing-file rescan.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class RescanTest extends GuardTestBase {

  use UserCreationTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'clamav',
    'help',
    'upload_guard_rescan',
    'upload_guard_reports',
  ];

  /**
   * Isolated public and private storage.
   */
  private string $directory;

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    $this->directory = realpath(sys_get_temp_dir()) . '/rescan-' . bin2hex(random_bytes(8));
    mkdir($this->directory, 0700);
    mkdir($this->directory . '/public', 0700);
    mkdir($this->directory . '/private', 0700);
    $this->setSetting('file_public_path', $this->directory . '/public');
    $this->setSetting('file_private_path', $this->directory . '/private');
  }

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installConfig(['upload_guard_rescan', 'upload_guard_reports']);
    $this->installSchema('user', ['users_data']);
    $this->setSetting('upload_guard', ['maximum_bytes' => 1024]);
    $this->container->get('stream_wrapper_manager')->register();
    $this->config('upload_guard_rescan.settings')->set('batch_size', 2)->save();
  }

  /**
   * {@inheritdoc}
   */
  protected function tearDown(): void {
    if (isset($this->directory)) {
      $this->container->get('file_system')->deleteRecursive($this->directory);
    }
    parent::tearDown();
  }

  /**
   * An EICAR fixture saved without upload validation is reported rejected.
   */
  public function testEicarStoredBeforeEnablementIsRejected(): void {
    $file = $this->storeFile('prior.com', $this->eicarBytes());
    $this->contentBoundScanner();
    $this->drain();
    $row = $this->rowFor((int) $file->id());
    $this->assertSame('rejected', $row['verdict']);
    $this->assertSame('public', $row['scheme']);
    $this->assertIsString($row['digest']);
    $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/D', $row['digest']);
    $this->assertNotSame('', $row['signature']);
  }

  /**
   * An interrupted run resumes at the last completed file ID and skips none.
   */
  public function testInterruptedRunResumesWithoutSkipping(): void {
    $files = [];
    for ($i = 1; $i <= 5; $i++) {
      $files[] = $this->storeFile("keep-$i.txt", 'ok-' . $i);
    }
    $this->contentBoundScanner();
    $rescan = $this->rescan();
    $rescan->start();
    $this->assertSame((int) $files[4]->id(), $rescan->progress()['through']);
    $batch = $rescan->processBatch();
    $this->assertSame(2, $batch);
    $this->assertSame('running', $rescan->progress()['status']);
    $this->assertCount(2, $rescan->reports());
    $first = array_column($rescan->reports(), 'fid');
    $this->assertSame([(int) $files[0]->id(), (int) $files[1]->id()], $first);

    $rescan->start();
    do {
      $batch = $rescan->processBatch();
    } while ($batch > 0);
    $this->assertSame('finished', $rescan->progress()['status']);
    $ids = array_column($rescan->reports(), 'fid');
    $this->assertSame(array_map(static fn(FileInterface $file): int => (int) $file->id(), $files), $ids);
    $this->assertSame(5, array_sum($rescan->progress()['counts']));
  }

  /**
   * A stored verdict whose cursor never advanced is counted once on resume.
   */
  public function testResumeCountsStoredVerdict(): void {
    $file = $this->storeFile('once.txt', 'ok');
    $this->contentBoundScanner();
    $rescan = $this->rescan();
    $rescan->start();
    $this->container->get('keyvalue')->get('upload_guard_rescan.verdicts')->set((string) $file->id(), [
      'fid' => (int) $file->id(),
      'scheme' => 'public',
      'verdict' => 'clean',
      'digest' => hash('sha256', 'ok'),
      'signature' => 'clamav',
    ]);
    $this->assertSame(1, $rescan->processBatch());
    $this->assertSame(1, $rescan->progress()['counts']['clean']);
    $this->assertCount(1, $rescan->reports());
    $this->assertSame((int) $file->id(), $rescan->progress()['cursor']);
  }

  /**
   * Report-only inspection leaves URIs, bytes and status unchanged.
   */
  public function testReportOnlyChangesNothing(): void {
    $file = $this->storeFile('stay.txt', 'harmless');
    $uri = $file->getFileUri();
    $bytes = file_get_contents($uri);
    $this->contentBoundScanner();
    $this->drain();
    $reloaded = File::load($file->id());
    $this->assertNotNull($reloaded);
    $this->assertSame($uri, $reloaded->getFileUri());
    $this->assertSame($bytes, file_get_contents($uri));
    $this->assertEquals(1, $reloaded->get('status')->value);
    $this->assertFileExists($this->directory . '/public/stay.txt');
    $this->assertArrayNotHasKey('quarantined', $this->rowFor((int) $file->id()));
  }

  /**
   * A scanner outage is unchecked and never recorded as clean.
   */
  public function testScannerOutageYieldsUncheckedNeverClean(): void {
    $file = $this->storeFile('opaque.txt', 'harmless');
    $scanner = $this->createMock(Scanner::class);
    $scanner->method('isEnabled')->willReturn(FALSE);
    $scanner->expects($this->never())->method('scan');
    $this->container->set('clamav', $scanner);
    $this->drain();
    $row = $this->rowFor((int) $file->id());
    $this->assertSame('unchecked', $row['verdict']);
    $this->assertNotSame('clean', $row['verdict']);
    $this->assertSame(0, $this->rescan()->progress()['counts']['clean']);
    $this->assertSame('harmless', file_get_contents($file->getFileUri()));
  }

  /**
   * An unchecked scanner result is never stored as clean.
   */
  public function testUncheckedScanIsNeverClean(): void {
    $file = $this->storeFile('maybe.txt', 'harmless');
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_UNCHECKED);
    $this->drain();
    $this->assertSame('unchecked', $this->rowFor((int) $file->id())['verdict']);
    $this->assertSame(0, $this->rescan()->progress()['counts']['clean']);
  }

  /**
   * JSON and render output omit paths, filenames and file contents.
   */
  public function testOutputContainsNoPathsOrContents(): void {
    $this->storeFile('secret.bin', $this->eicarBytes());
    $this->contentBoundScanner();
    $this->drain();
    $rescan = $this->rescan();
    $encoded = json_encode([
      'progress' => $rescan->progress(),
      'results' => $rescan->reports(),
    ], JSON_THROW_ON_ERROR);
    $this->assertStringNotContainsString($this->directory, $encoded);
    $this->assertStringNotContainsString('public://', $encoded);
    $this->assertStringNotContainsString('private://', $encoded);
    $this->assertStringNotContainsString('secret.bin', $encoded);
    $this->assertStringNotContainsString('EICAR', $encoded);
    $this->assertStringNotContainsString('X5O', $encoded);
    $this->assertStringNotContainsString($this->eicarBytes(), $encoded);

    User::create(['uid' => 1, 'name' => 'root', 'status' => 1])->save();
    $build = RescanReport::create($this->container)->report();
    $html = (string) $this->container->get('renderer')->renderInIsolation($build);
    $this->assertStringNotContainsString($this->directory, $html);
    $this->assertStringNotContainsString('secret.bin', $html);
    $this->assertStringNotContainsString('EICAR', $html);
    $this->assertStringNotContainsString($this->eicarBytes(), $html);
  }

  /**
   * Quarantine is a separate action and is not part of a report-only drain.
   */
  public function testQuarantineIsExplicit(): void {
    $rejected = $this->storeFile('bad.com', $this->eicarBytes());
    $clean = $this->storeFile('good.txt', 'harmless');
    $this->contentBoundScanner();
    $this->drain();
    $this->assertFileExists($this->directory . '/public/bad.com');
    $moved = $this->rescan()->quarantineRejected();
    $this->assertSame(['quarantined' => 1, 'failed' => 0], $moved);
    $this->assertFileDoesNotExist($this->directory . '/public/bad.com');
    $quarantine = $this->directory . '/private/upload-guard-rescan/' . $rejected->id() . '.bin';
    $this->assertFileExists($quarantine);
    $this->assertSame($this->eicarBytes(), file_get_contents($quarantine));
    $reloaded = File::load($rejected->id());
    $this->assertNotNull($reloaded);
    $this->assertSame('private://upload-guard-rescan/' . $rejected->id() . '.bin', $reloaded->getFileUri());
    $still = File::load($clean->id());
    $this->assertNotNull($still);
    $this->assertSame('public://good.txt', $still->getFileUri());
    $row = $this->rowFor((int) $rejected->id());
    $this->assertTrue($row['quarantined']);
    $this->assertSame('private', $row['scheme']);
    $encoded = json_encode($this->rescan()->reports(), JSON_THROW_ON_ERROR);
    $this->assertStringNotContainsString($this->directory, $encoded);
    $this->assertStringNotContainsString('bad.com', $encoded);
  }

  /**
   * A retry finishes a move that saved the URI and left the public copy.
   */
  public function testQuarantineRetryRemovesLeftoverPublicCopy(): void {
    $rejected = $this->storeFile('bad.com', $this->eicarBytes());
    $this->contentBoundScanner();
    $this->drain();
    $fid = (int) $rejected->id();
    $directory = 'private://upload-guard-rescan';
    $this->assertTrue($this->container->get('file_system')->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY));
    $private = $directory . '/' . $fid . '.bin';
    $this->assertTrue(copy((string) $rejected->getFileUri(), $private));
    $this->assertTrue(chmod($this->directory . '/private/upload-guard-rescan/' . $fid . '.bin', 0400));
    $rejected->setFileUri($private);
    $rejected->save();
    $store = $this->container->get('keyvalue')->get('upload_guard_rescan.verdicts');
    $row = $store->get((string) $fid);
    $this->assertIsArray($row);
    $row['origin_uri'] = 'public://bad.com';
    $store->set((string) $fid, $row);
    $this->assertFileExists($this->directory . '/public/bad.com');

    $moved = $this->rescan()->quarantineRejected();
    $this->assertSame(['quarantined' => 1, 'failed' => 0], $moved);
    $this->assertFileDoesNotExist($this->directory . '/public/bad.com');
    $this->assertFileExists($this->directory . '/private/upload-guard-rescan/' . $fid . '.bin');
    $reloaded = File::load($fid);
    $this->assertNotNull($reloaded);
    $this->assertSame($private, $reloaded->getFileUri());
    $stored = $this->rowFor($fid);
    $this->assertTrue($stored['quarantined']);
    $this->assertArrayNotHasKey('origin_uri', $stored);
    $encoded = json_encode($this->rescan()->reports(), JSON_THROW_ON_ERROR);
    $this->assertStringNotContainsString('origin_uri', $encoded);
    $this->assertStringNotContainsString('public://', $encoded);
    $this->assertStringNotContainsString('bad.com', $encoded);
  }

  /**
   * Quarantine leaves a rejected symlink and its target in place.
   */
  public function testQuarantineRefusesSymlink(): void {
    $file = $this->storeFile('alias.com', $this->eicarBytes());
    $this->contentBoundScanner();
    $this->drain();
    $this->assertSame('rejected', $this->rowFor((int) $file->id())['verdict']);
    $outside = $this->directory . '/outside.com';
    file_put_contents($outside, $this->eicarBytes());
    $this->assertTrue(unlink($this->directory . '/public/alias.com'));
    $this->assertTrue(symlink($outside, $this->directory . '/public/alias.com'));
    $moved = $this->rescan()->quarantineRejected();
    $this->assertSame(0, $moved['quarantined']);
    $this->assertGreaterThan(0, $moved['failed']);
    $this->assertTrue(is_link($this->directory . '/public/alias.com'));
    $this->assertFileExists($outside);
    $this->assertSame($this->eicarBytes(), file_get_contents($outside));
    $reloaded = File::load($file->id());
    $this->assertNotNull($reloaded);
    $this->assertSame('public://alias.com', $reloaded->getFileUri());
  }

  /**
   * Quarantine refuses a destination path that is already a symlink.
   */
  public function testQuarantineRefusesDestinationSymlink(): void {
    $rejected = $this->storeFile('bad.com', $this->eicarBytes());
    $this->contentBoundScanner();
    $this->drain();
    $outside = $this->directory . '/keep.txt';
    file_put_contents($outside, 'keep-me');
    $directory = 'private://upload-guard-rescan';
    $this->assertTrue($this->container->get('file_system')->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY));
    $destination = $this->directory . '/private/upload-guard-rescan/' . $rejected->id() . '.bin';
    $this->assertTrue(symlink($outside, $destination));
    $moved = $this->rescan()->quarantineRejected();
    $this->assertSame(0, $moved['quarantined']);
    $this->assertSame(1, $moved['failed']);
    $this->assertSame('keep-me', file_get_contents($outside));
    $this->assertFileExists($this->directory . '/public/bad.com');
    $this->assertTrue(is_link($destination));
  }

  /**
   * Quarantine refuses a rejected URI whose parent directory is a symlink.
   */
  public function testQuarantineRefusesParentSymlink(): void {
    $file = $this->storeFile('nested.com', $this->eicarBytes());
    $this->contentBoundScanner();
    $this->drain();
    $outside = $this->directory . '/outside-dir';
    mkdir($outside, 0700);
    file_put_contents($outside . '/nested.com', $this->eicarBytes());
    $this->assertTrue(unlink($this->directory . '/public/nested.com'));
    $this->assertTrue(symlink($outside, $this->directory . '/public/nested'));
    $file->setFileUri('public://nested/nested.com');
    $file->save();
    $moved = $this->rescan()->quarantineRejected();
    $this->assertSame(0, $moved['quarantined']);
    $this->assertSame(1, $moved['failed']);
    $this->assertFileExists($outside . '/nested.com');
    $this->assertTrue(is_link($this->directory . '/public/nested'));
  }

  /**
   * A filename containing two dots can still be quarantined.
   */
  public function testQuarantineAllowsDoubleDotFilename(): void {
    $rejected = $this->storeFile('report..pdf', $this->eicarBytes());
    $this->contentBoundScanner();
    $this->drain();
    $moved = $this->rescan()->quarantineRejected();
    $this->assertSame(['quarantined' => 1, 'failed' => 0], $moved);
    $this->assertFileDoesNotExist($this->directory . '/public/report..pdf');
    $reloaded = File::load($rejected->id());
    $this->assertNotNull($reloaded);
    $this->assertSame('private://upload-guard-rescan/' . $rejected->id() . '.bin', $reloaded->getFileUri());
  }

  /**
   * A retry does not delete a different file that reused the original path.
   */
  public function testQuarantineRetryKeepsReplacementFile(): void {
    $rejected = $this->storeFile('bad.com', $this->eicarBytes());
    $this->contentBoundScanner();
    $this->drain();
    $fid = (int) $rejected->id();
    $directory = 'private://upload-guard-rescan';
    $this->assertTrue($this->container->get('file_system')->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY));
    $private = $directory . '/' . $fid . '.bin';
    $this->assertTrue(copy((string) $rejected->getFileUri(), $private));
    $rejected->setFileUri($private);
    $rejected->save();
    $store = $this->container->get('keyvalue')->get('upload_guard_rescan.verdicts');
    $row = $store->get((string) $fid);
    $this->assertIsArray($row);
    $row['origin_uri'] = 'public://bad.com';
    $store->set((string) $fid, $row);
    file_put_contents($this->directory . '/public/bad.com', 'replacement');

    $moved = $this->rescan()->quarantineRejected();
    $this->assertSame(0, $moved['quarantined']);
    $this->assertSame(1, $moved['failed']);
    $this->assertSame('replacement', file_get_contents($this->directory . '/public/bad.com'));
    $this->assertFileExists($this->directory . '/private/upload-guard-rescan/' . $fid . '.bin');
  }

  /**
   * A managed symlink is unchecked and is not scanned through its target.
   */
  public function testSymlinkIsUnchecked(): void {
    $outside = $this->directory . '/outside-clean.txt';
    file_put_contents($outside, 'harmless');
    $this->assertTrue(symlink($outside, $this->directory . '/public/alias.txt'));
    $file = File::create([
      'uri' => 'public://alias.txt',
      'filename' => 'alias.txt',
      'status' => 1,
    ]);
    $file->save();
    $this->contentBoundScanner();
    $this->drain();
    $this->assertSame('unchecked', $this->rowFor((int) $file->id())['verdict']);
    $this->assertSame('harmless', file_get_contents($outside));
  }

  /**
   * A regular temporary file is still inspected after path checks.
   */
  public function testTemporaryRegularFileIsInspected(): void {
    $directory = 'temporary://rescan-files-' . bin2hex(random_bytes(4));
    $this->assertTrue($this->container->get('file_system')->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY));
    $uri = $directory . '/keep.txt';
    file_put_contents($uri, 'harmless');
    $file = File::create([
      'uri' => $uri,
      'filename' => 'keep.txt',
      'status' => 1,
    ]);
    $file->save();
    try {
      $this->contentBoundScanner();
      $this->drain();
      $this->assertSame('clean', $this->rowFor((int) $file->id())['verdict']);
      $this->assertSame('harmless', file_get_contents($uri));
    }
    finally {
      $this->container->get('file_system')->deleteRecursive($directory);
    }
  }

  /**
   * A temporary symlink is unchecked and is not scanned through its target.
   */
  public function testTemporarySymlinkIsUnchecked(): void {
    $directory = 'temporary://rescan-links-' . bin2hex(random_bytes(4));
    $this->assertTrue($this->container->get('file_system')->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY));
    $prepared = $this->container->get('file_system')->realpath($directory);
    $this->assertIsString($prepared);
    $outside = $this->directory . '/temporary-target.txt';
    $this->assertNotFalse(file_put_contents($outside, 'harmless'));
    $this->assertTrue(symlink($outside, $prepared . '/alias.txt'));
    $file = File::create([
      'uri' => $directory . '/alias.txt',
      'filename' => 'alias.txt',
      'status' => 1,
    ]);
    $file->save();
    try {
      $this->contentBoundScanner();
      $this->drain();
      $this->assertSame('unchecked', $this->rowFor((int) $file->id())['verdict']);
      $this->assertSame('harmless', file_get_contents($outside));
    }
    finally {
      $this->container->get('file_system')->deleteRecursive($directory);
    }
  }

  /**
   * An interrupted reset starts over instead of reusing leftover verdicts.
   */
  public function testInterruptedResetStartsOver(): void {
    $file = $this->storeFile('again.txt', 'ok');
    $this->contentBoundScanner();
    $rescan = $this->rescan();
    $rescan->start();
    $this->assertSame(1, $rescan->processBatch());
    $progress = $this->container->get('state')->get('upload_guard_rescan.progress');
    $this->assertIsArray($progress);
    $progress['status'] = 'resetting';
    $progress['cursor'] = 0;
    $this->container->get('state')->set('upload_guard_rescan.progress', $progress);
    $rescan->start();
    $this->assertSame('running', $rescan->progress()['status']);
    $this->assertSame([], $rescan->reports());
    $this->assertSame(1, $rescan->processBatch());
    $this->assertSame('clean', $this->rowFor((int) $file->id())['verdict']);
  }

  /**
   * A leftover public copy keeps the row unquarantined until removal succeeds.
   */
  public function testQuarantineKeepsRejectedWhenPublicCopyRemains(): void {
    $rejected = $this->storeFile('bad.com', $this->eicarBytes());
    $this->contentBoundScanner();
    $this->drain();
    $public = $this->directory . '/public';
    $this->assertTrue(chmod($public, 0555));
    try {
      $moved = $this->rescan()->quarantineRejected();
      $this->assertSame(0, $moved['quarantined']);
      $this->assertSame(1, $moved['failed']);
      $this->assertFileExists($public . '/bad.com');
      $this->assertArrayNotHasKey('quarantined', $this->rowFor((int) $rejected->id()));
    }
    finally {
      chmod($public, 0700);
    }
    $retried = $this->rescan()->quarantineRejected();
    $this->assertSame(['quarantined' => 1, 'failed' => 0], $retried);
    $this->assertFileDoesNotExist($public . '/bad.com');
    $this->assertTrue($this->rowFor((int) $rejected->id())['quarantined']);
  }

  /**
   * A queue item from a discarded run does not scan the replacement run.
   */
  public function testStaleQueueItemLeavesCurrentRunUntouched(): void {
    $this->storeFile('one.txt', 'one');
    $this->storeFile('two.txt', 'two');
    $this->storeFile('three.txt', 'three');
    $this->contentBoundScanner();
    $rescan = $this->rescan();
    $rescan->start();
    $stale = $rescan->progress()['run_id'];
    $this->assertIsString($stale);
    $rescan->start(TRUE);
    $this->assertNotSame($stale, $rescan->progress()['run_id']);
    $worker = Inspect::create($this->container, [], 'upload_guard_rescan', []);
    $worker->processItem($stale);
    $this->assertSame([], $rescan->reports());
    $this->assertSame(0, $rescan->progress()['cursor']);
    $this->assertSame('running', $rescan->progress()['status']);
    $this->assertSame(0, array_sum($rescan->progress()['counts']));
  }

  /**
   * A held run lock blocks reset and batch processing.
   */
  public function testHeldLockBlocksResetAndBatch(): void {
    $this->storeFile('keep.txt', 'ok');
    $this->contentBoundScanner();
    $this->rescan()->start();
    $this->assertSame(1, $this->rescan()->processBatch());
    $this->assertCount(1, $this->rescan()->reports());
    $runId = $this->rescan()->progress()['run_id'];

    $lock = $this->createMock(LockBackendInterface::class);
    $lock->method('acquire')->willReturn(FALSE);
    $blocked = $this->rescanWithLock($lock);

    try {
      $blocked->start(TRUE);
      $this->fail('Reset must refuse while another process holds the run lock.');
    }
    catch (\RuntimeException $e) {
      $this->assertSame('Rescan already in progress.', $e->getMessage());
    }
    $this->assertSame($runId, $this->rescan()->progress()['run_id']);
    $this->assertCount(1, $this->rescan()->reports());

    try {
      $blocked->processBatch();
      $this->fail('A batch must retry while another process holds the run lock.');
    }
    catch (DelayedRequeueException) {
    }
    $this->assertCount(1, $this->rescan()->reports());
  }

  /**
   * The queue worker records a batch and enqueues the remainder.
   */
  public function testQueueWorkerBatchesByFileId(): void {
    $this->storeFile('one.txt', 'one');
    $this->storeFile('two.txt', 'two');
    $this->storeFile('three.txt', 'three');
    $this->contentBoundScanner();
    $rescan = $this->rescan();
    $rescan->start();
    $worker = Inspect::create($this->container, [], 'upload_guard_rescan', []);
    $worker->processItem($rescan->progress()['run_id']);
    $this->assertCount(2, $rescan->reports());
    $this->assertSame('running', $rescan->progress()['status']);
    $this->assertGreaterThan(0, $this->container->get('queue')->get('upload_guard_rescan')->numberOfItems());
    $worker->processItem($rescan->progress()['run_id']);
    $worker->processItem($rescan->progress()['run_id']);
    $this->assertSame('finished', $rescan->progress()['status']);
    $this->assertCount(3, $rescan->reports());
  }

  /**
   * Uninstall removes state, verdicts and queued work.
   */
  public function testUninstallClearsStateAndQueue(): void {
    $this->storeFile('gone.txt', 'harmless');
    $this->contentBoundScanner();
    $this->rescan()->start();
    $this->rescan()->processBatch();
    $this->assertNotNull($this->container->get('state')->get('upload_guard_rescan.progress'));
    $this->container->get('module_installer')->uninstall(['upload_guard_rescan']);
    $this->assertNull($this->container->get('state')->get('upload_guard_rescan.progress'));
    $this->assertSame([], $this->container->get('keyvalue')->get('upload_guard_rescan.verdicts')->getAll());
    $this->assertSame(0, $this->container->get('queue')->get('upload_guard_rescan')->numberOfItems());
  }

  /**
   * Missing Audit Chain does not fail a run and writes no file payload.
   */
  public function testAuditChainAbsenceDoesNotFail(): void {
    $this->assertFalse($this->container->get('module_handler')->moduleExists('upload_guard_audit_chain'));
    $this->storeFile('plain.txt', 'harmless');
    $this->contentBoundScanner();
    $this->drain();
    $this->assertSame('finished', $this->rescan()->progress()['status']);
    $this->assertSame('clean', $this->rescan()->reports()[0]['verdict']);
  }

  /**
   * A run stops at the highest file ID captured when it started.
   */
  public function testRunStopsAtInventoryCeiling(): void {
    $prior = $this->storeFile('prior.txt', 'ok');
    $this->contentBoundScanner();
    $rescan = $this->rescan();
    $rescan->start();
    $later = $this->storeFile('later.txt', 'ok');
    do {
      $batch = $rescan->processBatch();
    } while ($batch > 0);
    $this->assertSame('finished', $rescan->progress()['status']);
    $ids = array_column($rescan->reports(), 'fid');
    $this->assertSame([(int) $prior->id()], $ids);
    $this->assertNotContains((int) $later->id(), $ids);
    $this->assertSame((int) $prior->id(), $rescan->progress()['through']);
    $this->assertSame(1, array_sum($rescan->progress()['counts']));
  }

  /**
   * Audit Chain records start, finish and counts without file payload.
   */
  public function testAuditChainRecordsStartFinishAndCounts(): void {
    $this->storeFile('plain.txt', 'harmless');
    $this->contentBoundScanner();
    /** @var object{calls: list<array{0: string, 1: string, 2: array}>} $audit */
    $audit = $this->recordingAudit();
    $rescan = $this->rescanWithAudit($audit);
    $rescan->start();
    do {
      $batch = $rescan->processBatch();
    } while ($batch > 0);
    $this->assertSame('finished', $rescan->progress()['status']);
    $this->assertCount(2, $audit->calls);
    $this->assertSame('upload_guard', $audit->calls[0][0]);
    $this->assertSame('rescan_started', $audit->calls[0][1]);
    $this->assertSame([
      'clean' => 0,
      'rejected' => 0,
      'unchecked' => 0,
    ], $audit->calls[0][2]);
    $this->assertSame('upload_guard', $audit->calls[1][0]);
    $this->assertSame('rescan_finished', $audit->calls[1][1]);
    $this->assertSame([
      'clean' => 1,
      'rejected' => 0,
      'unchecked' => 0,
    ], $audit->calls[1][2]);
    $encoded = json_encode($audit->calls, JSON_THROW_ON_ERROR);
    $this->assertStringNotContainsString($this->directory, $encoded);
    $this->assertStringNotContainsString('plain.txt', $encoded);
    $this->assertStringNotContainsString('public://', $encoded);
    $this->assertStringNotContainsString('harmless', $encoded);
  }

  /**
   * An Audit Chain outage leaves the rescan verdict in place.
   */
  public function testAuditChainOutageDoesNotFailRun(): void {
    $file = $this->storeFile('plain.txt', 'harmless');
    $this->contentBoundScanner();
    $audit = new class {

      /**
       * Rejects every Audit Chain write.
       */
      public function log(string $channel, string $operation, array $metadata = []): void {
        throw new \RuntimeException('audit unavailable');
      }

    };
    $rescan = $this->rescanWithAudit($audit);
    $rescan->start();
    do {
      $batch = $rescan->processBatch();
    } while ($batch > 0);
    $this->assertSame('finished', $rescan->progress()['status']);
    $this->assertSame('clean', $this->rowFor((int) $file->id())['verdict']);
    $this->assertSame('public://plain.txt', File::load($file->id())?->getFileUri());
  }

  /**
   * Operators with the rescan permission can open the report; others cannot.
   */
  public function testReportPermissionBoundary(): void {
    $this->installConfig(['user']);
    User::create(['uid' => 1, 'name' => 'root', 'status' => 1])->save();
    $denied = $this->createUser([]);
    $allowed = $this->createUser(['view upload guard rescan']);
    $access = $this->container->get('access_manager');
    $this->assertFalse($access->checkNamedRoute('upload_guard_rescan.report', [], $denied));
    $this->assertFalse($access->checkNamedRoute('upload_guard_rescan.report', [], new AnonymousUserSession()));
    $this->assertTrue($access->checkNamedRoute('upload_guard_rescan.report', [], $allowed));
    $this->assertFalse($allowed->hasPermission('quarantine upload guard files'));
  }

  /**
   * Overview help is non-empty and tour selectors match the rendered report.
   */
  public function testHelpAndTourSelectors(): void {
    $match = $this->createMock(RouteMatchInterface::class);
    $output = upload_guard_rescan_help('help.page.upload_guard_rescan', $match);
    $this->assertIsString($output);
    $this->assertStringContainsString('report-only', $output);
    $this->assertStringContainsString('unchecked', $output);
    $this->assertNull(upload_guard_rescan_help('system.status', $match));

    $file = dirname(__DIR__, 3) . '/config/optional/tour.tour.upload_guard_rescan.yml';
    $data = Yaml::parseFile($file);
    $this->assertSame('upload_guard_rescan.report', $data['routes'][0]['route_name']);
    $this->assertArrayNotHasKey('module', $data);
    $build = RescanReport::create($this->container)->report();
    $html = (string) $this->container->get('renderer')->renderInIsolation($build);
    $document = new \DOMDocument();
    $this->assertTrue($document->loadHTML($html, LIBXML_NOERROR));
    $xpath = new \DOMXPath($document);
    $converter = new CssSelectorConverter();
    foreach ($data['tips'] as $id => $tip) {
      $this->assertIsString($tip['selector']);
      $this->assertNotSame('', $tip['selector'], $id);
      $nodes = $xpath->query($converter->toXPath($tip['selector']));
      $this->assertNotFalse($nodes);
      $this->assertGreaterThan(0, $nodes->length, $id);
    }
  }

  /**
   * Standard EICAR bytes. Harmless; scanners treat it as a test signature.
   */
  private function eicarBytes(): string {
    return 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  }

  /**
   * Stores a managed file without going through upload validation.
   */
  private function storeFile(string $name, string $bytes): FileInterface {
    $uri = 'public://' . $name;
    file_put_contents($uri, $bytes);
    $file = File::create([
      'uri' => $uri,
      'filename' => $name,
      'status' => 1,
    ]);
    $file->save();
    return $file;
  }

  /**
   * Binds verdicts to snapshot contents instead of file names.
   */
  private function contentBoundScanner(): Scanner {
    $scanner = $this->scanner();
    $scanner->method('scan')->willReturnCallback(function (FileInterface $file): int {
      $contents = file_get_contents($file->getFileUri());
      if (is_string($contents) && str_contains($contents, 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE')) {
        return Scanner::FILE_IS_INFECTED;
      }
      return Scanner::FILE_IS_CLEAN;
    });
    return $scanner;
  }

  /**
   * Starts a run and drains every remaining batch.
   */
  private function drain(): void {
    $rescan = $this->rescan();
    $rescan->start();
    do {
      $batch = $rescan->processBatch();
    } while ($batch > 0);
  }

  /**
   * Returns the rescan service after scanner mocks are in place.
   */
  private function rescan(): Rescan {
    return $this->container->get(Rescan::class);
  }

  /**
   * Builds a rescan service that uses the given lock backend.
   */
  private function rescanWithLock(LockBackendInterface $lock, mixed $audit = NULL): Rescan {
    return new Rescan(
      $this->container->get('upload_guard.policy'),
      $this->container->get('upload_guard.scanners'),
      $this->container->get('entity_type.manager'),
      $this->container->get('queue'),
      $this->container->get('state'),
      $this->container->get('keyvalue'),
      $lock,
      $this->container->get('file_system'),
      $this->container->get('datetime.time'),
      $this->container->get('config.factory'),
      $this->container->get('logger.channel.upload_guard_rescan'),
      $audit,
    );
  }

  /**
   * Builds a rescan service that records Audit Chain calls.
   */
  private function rescanWithAudit(object $audit): Rescan {
    return $this->rescanWithLock($this->container->get('lock'), $audit);
  }

  /**
   * Captures channel, operation and metadata from Audit Chain.
   *
   * @return object
   *   Test double with a public $calls list of log arguments.
   */
  private function recordingAudit(): object {
    return new class() {

      /**
       * Recorded log arguments.
       *
       * @var list<array{0: string, 1: string, 2: array}>
       */
      public array $calls = [];

      /**
       * Records one Audit Chain write.
       */
      public function log(string $channel, string $operation, array $metadata = []): void {
        $this->calls[] = [$channel, $operation, $metadata];
      }

    };
  }

  /**
   * Returns the recorded row for one file ID.
   */
  private function rowFor(int $fid): array {
    foreach ($this->rescan()->reports() as $row) {
      if ((int) $row['fid'] === $fid) {
        return $row;
      }
    }
    $this->fail('Missing verdict for file ' . $fid);
  }

}

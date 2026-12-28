<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\Core\File\Exception\FileWriteException;
use Drupal\Core\File\Exception\InvalidStreamWrapperException;
use Drupal\Core\File\FileExists;
use Drupal\file\Upload\InputStreamUploadedFile;
use Drupal\file\Validation\FileValidationEvent;
use Drupal\upload_guard_storage\GuardedFileSystem;
use Drupal\upload_guard_storage\RemoteStorageInterface;
use Drupal\upload_guard_storage\VerifiedUploadHandler;
use Drupal\upload_guard_storage\VerifiedWriter;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Exercises real local storage with Drupal's file services.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class StorageTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['clamav', 'upload_guard_storage'];

  /**
   * Temporary private file root.
   */
  private string $directory;

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    $this->directory = sys_get_temp_dir() . '/guard-' . bin2hex(random_bytes(12));
    mkdir($this->directory, 0700);
    mkdir($this->directory . '/public', 0700);
    mkdir($this->directory . '/private', 0700);
    $this->setSetting('file_private_path', $this->directory . '/private');
    $this->setSetting('file_public_path', $this->directory . '/public');
  }

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->container->get('stream_wrapper_manager')->register();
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
   * Exercises the input stream path shared by JSON:API and REST uploads.
   */
  public function testStream(): void {
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturn(Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_INFECTED);
    $handler = $this->container->get('file.upload_handler');
    $this->assertInstanceOf(VerifiedUploadHandler::class, $handler);
    $path = $this->directory . '/input';
    // A later validator changes the original after the clean verdict.
    $this->container->get('event_dispatcher')->addListener(FileValidationEvent::class, static function () use ($path): void {
      file_put_contents($path, 'changed');
    }, -200);
    foreach (['clean', 'rejected'] as $data) {
      file_put_contents($path, $data);
      $input = new InputStreamUploadedFile('sample.txt', 'sample.txt', $path, strlen($data));
      $result = $handler->handleFileUpload($input, [], 'private://', FileExists::Replace, FALSE);
      $this->assertSame($data === 'rejected', $result->hasViolations());
      $this->assertSame('clean', file_get_contents('private://sample.txt'));
    }
  }

  /**
   * Locale downloads use the same scan and replacement rules as other files.
   */
  public function testTranslations(): void {
    $this->enableModules(['language', 'locale']);
    $this->setSetting('locale_translation_path', $this->directory);
    if (version_compare(\Drupal::VERSION, '11.4', '<')) {
      $this->config('locale.settings')->set('translation.path', $this->directory)->save();
    }
    $this->container->get('stream_wrapper_manager')->register();
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_INFECTED,
    );
    $files = $this->container->get('file_system');
    $uri = 'translations://example.es.po';
    $this->assertSame($uri, $files->saveData('clean', $uri, FileExists::Replace));
    try {
      $files->saveData('blocked', $uri, FileExists::Replace);
      $this->fail('A rejected translation must not replace the previous file.');
    }
    catch (FileWriteException) {
      $this->assertSame('clean', file_get_contents($uri));
    }
  }

  /**
   * Verifies managed writes, collision handling and blocked replacements.
   */
  public function testImport(): void {
    $this->scanner()->expects($this->exactly(4))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_UNCHECKED,
    );
    $repo = $this->container->get('file.repository');
    $this->assertInstanceOf(GuardedFileSystem::class, $this->container->get('file_system'));
    $uri = 'private://sample.txt';
    $first = $repo->writeData('one', $uri);
    $second = $repo->writeData('two', $uri);
    $this->assertNotSame($uri, $second->getFileUri());
    $this->assertSame('two', file_get_contents($second->getFileUri()));
    $this->assertSame($first->id(), $repo->writeData('three', $uri, FileExists::Replace)->id());
    try {
      $repo->writeData('reject', $uri, FileExists::Replace);
      $this->fail('An unchecked replacement must be denied.');
    }
    catch (FileWriteException) {
      $this->assertSame('three', file_get_contents($uri));
    }
  }

  /**
   * Refuses symlinks, traversal and remote writes without changing content.
   */
  public function testUnsafeDestination(): void {
    $this->scanner()->method('scan')->willReturn(Scanner::FILE_IS_CLEAN);
    $repo = $this->container->get('file.repository');
    $original = $this->directory . '/original.txt';
    file_put_contents($original, 'original');
    $link = $this->directory . '/private/link.txt';
    symlink($original, $link);
    try {
      foreach (['private://link.txt', 'private://sub/../original.txt', 'remote://sample.txt'] as $uri) {
        try {
          $repo->writeData('change', $uri, FileExists::Replace);
          $this->fail('Unsafe destination accepted.');
        }
        catch (FileWriteException | InvalidStreamWrapperException) {
          $this->assertSame('original', file_get_contents($original));
          $this->assertTrue(is_link($link));
        }
      }
    }
    finally {
      unlink($link);
    }
  }

  /**
   * Proves that direct writes, streams and transfers require a clean result.
   */
  public function testDirectWrites(): void {
    $this->scanner()->expects($this->exactly(6))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_INFECTED,
      Scanner::FILE_IS_UNCHECKED,
    );
    $fs = $this->container->get('file_system');
    $source = $fs->saveData('safe', 'private://direct.txt');
    $this->assertSame('safe', file_get_contents($source));
    $copy = $fs->copy($source, 'private://copy.txt');
    $target = $fs->move($copy, 'private://target.txt');
    $this->assertFileDoesNotExist($copy);
    $this->assertSame('safe', file_get_contents($target));
    $input = fopen($source, 'rb');
    try {
      $result = $this->container->get(VerifiedWriter::class)->write($input, 'private://stream.txt');
      $this->assertTrue(is_resource($input));
      $this->assertSame('safe', file_get_contents($result));
    }
    finally {
      fclose($input);
    }
    foreach (['saveData', 'move'] as $method) {
      try {
        $fs->$method($method === 'move' ? $source : 'blocked', $target, FileExists::Replace);
        $this->fail('Refused content must never replace a file.');
      }
      catch (FileWriteException) {
        $this->assertSame('safe', file_get_contents($source));
        $this->assertSame('safe', file_get_contents($target));
      }
    }
    $this->assertFalse($fs->moveUploadedFile($this->directory . '/private/direct.txt', $target));
  }

  /**
   * Publishes a clean public upload and refuses a failed replacement.
   */
  public function testPublicPublication(): void {
    $fs = $this->container->get('file_system');
    $root = realpath($this->directory . '/public');
    $this->assertNotFalse($root);
    $this->assertSame($root, $fs->realpath('public://'));
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_INFECTED,
    );
    $repo = $this->container->get('file.repository');
    $uri = 'public://notice.txt';
    $this->assertSame($uri, $repo->writeData('clean', $uri)->getFileUri());
    $this->assertSame('clean', file_get_contents($uri));
    try {
      $repo->writeData('blocked', $uri, FileExists::Replace);
      $this->fail('A rejected public replacement must not replace the previous file.');
    }
    catch (FileWriteException) {
      $this->assertSame('clean', file_get_contents($uri));
    }
  }

  /**
   * PHP filesystem calls bypass Drupal and must be listed as uncovered writes.
   */
  public function testUnenforcedDirectWrite(): void {
    $this->scanner()->expects($this->never())->method('scan');
    $uri = 'private://raw.txt';
    $this->assertSame(7, file_put_contents($uri, 'unsaved'));
    $this->assertSame('unsaved', file_get_contents($uri));
    $this->assertFileExists($this->directory . '/private/raw.txt');
  }

  /**
   * Allows only a complete private object to reach the delivery callback.
   */
  public function testPrivateSnapshot(): void {
    $remote = $this->createMock(RemoteStorageInterface::class);
    $remote->method('supports')->willReturn(TRUE);
    $remote->expects($this->never())->method('publish');
    $this->scanner()->expects($this->exactly(2))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN, Scanner::FILE_IS_UNCHECKED,
    );
    $writer = new VerifiedWriter(
      $this->container->get('file_system'),
      $this->container->get('upload_guard.policy'),
      $remote,
    );
    $uri = 'private://object.txt';
    file_put_contents($uri, 'checked');
    $snapshot = NULL;
    $writer->inspectPrivate($uri, function (string $path, string $digest) use ($uri, &$snapshot): void {
      $snapshot = $path;
      file_put_contents($uri, 'changed');
      $this->assertSame('checked', file_get_contents($path));
      $this->assertSame(hash('sha256', 'checked'), $digest);
    });
    $this->assertNotNull($snapshot);
    $this->assertFileDoesNotExist($snapshot);
    $refusals = 0;
    $delivered = FALSE;
    file_put_contents('private://large.txt', str_repeat('x', 33));
    foreach ([$uri, 'public://object.txt', 'private://large.txt', 'private://../object.txt'] as $path) {
      try {
        $writer->inspectPrivate($path, static function () use (&$delivered): void {
          $delivered = TRUE;
        });
      }
      catch (FileWriteException) {
        $refusals++;
      }
    }
    $this->assertFalse($delivered);
    $this->assertSame(4, $refusals);
  }

}

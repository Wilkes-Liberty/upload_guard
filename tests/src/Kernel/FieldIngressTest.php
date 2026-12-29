<?php

declare(strict_types=1);

namespace Drupal\Tests\upload_guard\Kernel;

use Drupal\clamav\Scanner;
use Drupal\Core\File\FileExists;
use Drupal\entity_test\Entity\EntityTest;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\file\Entity\File;
use Drupal\file\Upload\FileUploadHandlerInterface;
use Drupal\file\Upload\InputStreamUploadedFile;
use Drupal\upload_guard_reports\Coverage;
use Drupal\upload_guard_storage\VerifiedUploadHandler;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Exercises file fields, Media sources and the JSON:API stream handler.
 *
 * @group upload_guard
 */
#[Group('upload_guard')]
#[RunTestsInSeparateProcesses]
final class FieldIngressTest extends GuardTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'clamav',
    'entity_test',
    'image',
    'media',
    'upload_guard_storage',
    'upload_guard_reports',
  ];

  /**
   * Isolated public and private storage on one filesystem.
   */
  private string $directory;

  /**
   * {@inheritdoc}
   */
  protected function bootEnvironment(): void {
    parent::bootEnvironment();
    $this->directory = sys_get_temp_dir() . '/fields-' . bin2hex(random_bytes(12));
    mkdir($this->directory, 0700);
    mkdir($this->directory . '/public', 0700);
    mkdir($this->directory . '/private', 0700);
    $this->setSetting('file_public_path', $this->directory . '/public');
    $this->setSetting('file_private_path', $this->directory . '/private');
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
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installEntitySchema('entity_test');
    $this->installEntitySchema('media');
    $this->installConfig(['field', 'file', 'image', 'media', 'upload_guard_reports']);
    $this->setSetting('upload_guard', ['maximum_bytes' => 32]);
  }

  /**
   * File fields, Media and stream uploads share the same fail-closed outcomes.
   */
  public function testFieldMediaAndStreamOutcomes(): void {
    $this->scanner()->expects($this->exactly(6))->method('scan')->willReturn(
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_INFECTED,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_UNCHECKED,
      Scanner::FILE_IS_CLEAN,
      Scanner::FILE_IS_INFECTED,
    );
    $this->createFileField('field_public', 'public');
    $this->createFileField('field_private', 'private');
    $validator = $this->container->get('file.validator');
    $clean = $this->stage('temporary://clean.txt', 'sample');
    $this->assertCount(0, $validator->validate($clean, []));
    $refused = $this->stage('temporary://bad.txt', 'sample');
    $violations = $validator->validate($refused, []);
    $this->assertCount(1, $violations);
    $this->assertSame('upload_guard.rejected', $violations[0]->getCode());
    $this->assertStringNotContainsString('temporary://', (string) $violations[0]->getMessage());

    $private = $this->stage('temporary://media.txt', 'sample');
    $this->assertCount(0, $validator->validate($private, []));
    $blocked = $this->stage('temporary://blocked.txt', 'sample');
    $this->assertCount(1, $validator->validate($blocked, []));

    $handler = $this->container->get('file.upload_handler');
    $this->assertInstanceOf(VerifiedUploadHandler::class, $handler);
    if (interface_exists(FileUploadHandlerInterface::class)) {
      $this->assertInstanceOf(FileUploadHandlerInterface::class, $handler);
    }
    // Drupal 10 needs the legacy flag to return violations instead of throwing.
    $legacy = version_compare(\Drupal::VERSION, '11.0.0', '<') ? [FALSE] : [];
    $path = $this->directory . '/private/input';
    file_put_contents($path, 'clean');
    $ok = $handler->handleFileUpload(new InputStreamUploadedFile('api.txt', 'api.txt', $path, 5), [], 'private://', FileExists::Replace, ...$legacy);
    $this->assertFalse($ok->hasViolations());
    file_put_contents($path, 'virus');
    $denied = $handler->handleFileUpload(new InputStreamUploadedFile('api.txt', 'api.txt', $path, 5), [], 'private://', FileExists::Replace, ...$legacy);
    $this->assertTrue($denied->hasViolations());
    $this->assertSame('clean', file_get_contents('private://api.txt'));

    $build = Coverage::create($this->container)->report();
    $schemes = array_column($build['fields']['#rows'], 1);
    $this->assertContains('public', $schemes);
    $this->assertContains('private', $schemes);
    $this->assertStringNotContainsString($this->directory, json_encode($build, JSON_THROW_ON_ERROR));
  }

  /**
   * Creates a file field on the test entity.
   */
  private function createFileField(string $name, string $scheme): void {
    $storage = FieldStorageConfig::create([
      'entity_type' => 'entity_test',
      'field_name' => $name,
      'type' => 'file',
      'settings' => ['uri_scheme' => $scheme],
    ]);
    $storage->save();
    FieldConfig::create([
      'field_storage' => $storage,
      'bundle' => 'entity_test',
      'label' => $name,
    ])->save();
    EntityTest::create(['name' => $name])->save();
  }

  /**
   * Writes a new managed file without invoking form widgets.
   */
  private function stage(string $uri, string $bytes): File {
    file_put_contents($uri, $bytes);
    return File::create(['uri' => $uri, 'filename' => basename($uri)]);
  }

}

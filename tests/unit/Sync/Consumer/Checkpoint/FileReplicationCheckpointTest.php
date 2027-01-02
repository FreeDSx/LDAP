<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Checkpoint;

use FreeDSx\Ldap\Server\System\Files\AtomicFile;
use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\FileReplicationCheckpoint;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\OperatingSystem;

final class FileReplicationCheckpointTest extends TestCase
{
    private string $directory;

    private string $path;

    private FileReplicationCheckpoint $subject;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/freedsx_ckpt_' . uniqid(
            '',
            true,
        );
        mkdir($this->directory);
        $this->path = $this->directory . '/replica.cookie';
        $this->subject = new FileReplicationCheckpoint(AtomicFile::fromPath($this->path));
    }

    protected function tearDown(): void
    {
        chmod(
            $this->directory,
            0700,
        );
        if (is_dir($this->path)) {
            rmdir($this->path);
        }
        foreach ($this->filesInDirectory() as $file) {
            unlink($this->directory . '/' . $file);
        }
        rmdir($this->directory);
    }

    public function test_read_returns_null_when_no_checkpoint_exists(): void
    {
        self::assertNull($this->subject->read());
    }

    public function test_a_checkpoint_in_a_writable_directory_is_usable(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertUsable();
    }

    public function test_a_checkpoint_whose_directory_is_missing_is_not_usable(): void
    {
        $path = $this->directory . '/missing/replica.cookie';
        $subject = new FileReplicationCheckpoint(AtomicFile::fromPath($path));

        $this->expectExceptionObject(new FileException(sprintf(
            'The directory of the replication checkpoint at "%s" is missing or not writable.',
            $path,
        )));

        $subject->assertUsable();
    }

    public function test_a_checkpoint_whose_directory_is_not_writable_is_not_usable(): void
    {
        $this->skipWhenPermissionsDoNotApply();
        chmod(
            $this->directory,
            0500,
        );

        $this->expectExceptionObject(new FileException(sprintf(
            'The directory of the replication checkpoint at "%s" is missing or not writable.',
            $this->path,
        )));

        $this->subject->assertUsable();
    }

    public function test_a_checkpoint_that_cannot_be_read_is_not_usable(): void
    {
        $this->skipWhenPermissionsDoNotApply();
        $this->subject->write('cookie');
        chmod(
            $this->path,
            0000,
        );

        $this->expectExceptionObject(new FileException(sprintf(
            'Unable to read the replication checkpoint at "%s".',
            $this->path,
        )));

        $this->subject->assertUsable();
    }

    public function test_a_checkpoint_path_that_is_a_directory_is_not_usable(): void
    {
        mkdir($this->path);

        $this->expectExceptionObject(new FileException(sprintf(
            'The replication checkpoint at "%s" is a directory.',
            $this->path,
        )));

        $this->subject->assertUsable();
    }

    public function test_a_checkpoint_that_cannot_be_read_is_reported(): void
    {
        $this->skipWhenPermissionsDoNotApply();
        $this->subject->write('cookie');
        chmod(
            $this->path,
            0000,
        );

        $this->expectException(FileException::class);

        $this->subject->read();
    }

    public function test_write_then_read_round_trips_the_cookie(): void
    {
        $this->subject->write('cookie-123');

        self::assertSame(
            'cookie-123',
            $this->subject->read(),
        );
    }

    public function test_write_replaces_a_previous_checkpoint(): void
    {
        $this->subject->write('first');
        $this->subject->write('second');

        self::assertSame(
            'second',
            $this->subject->read(),
        );
    }

    public function test_a_binary_cookie_round_trips(): void
    {
        $cookie = "rid=001,csn=\x00\x01\xff\x7f";

        $this->subject->write($cookie);

        self::assertSame(
            $cookie,
            $this->subject->read(),
        );
    }

    public function test_write_leaves_no_temp_file_behind(): void
    {
        $this->subject->write('cookie');

        self::assertSame(
            ['replica.cookie'],
            $this->filesInDirectory(),
        );
    }

    public function test_clear_removes_the_checkpoint(): void
    {
        $this->subject->write('cookie');

        $this->subject->clear();

        self::assertNull($this->subject->read());
        self::assertFileDoesNotExist($this->path);
    }

    public function test_clear_without_a_checkpoint_leaves_none(): void
    {
        $this->subject->clear();

        self::assertNull($this->subject->read());
    }

    private function skipWhenPermissionsDoNotApply(): void
    {
        if (OperatingSystem::isWindows() || (function_exists('posix_geteuid') && posix_geteuid() === 0)) {
            self::markTestSkipped('File permissions do not keep this user out.');
        }
    }

    /**
     * @return list<string>
     */
    private function filesInDirectory(): array
    {
        return array_values(array_diff(
            scandir($this->directory) ?: [],
            ['.', '..'],
        ));
    }
}

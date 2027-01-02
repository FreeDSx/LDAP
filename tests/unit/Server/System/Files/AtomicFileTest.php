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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Files;

use FreeDSx\Ldap\Server\System\Files\AtomicFile;
use FreeDSx\Ldap\Server\System\Files\FileException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Tests\Support\FreeDSx\Ldap\Server\System\OperatingSystem;

final class AtomicFileTest extends TestCase
{
    private string $directory;

    private string $path;

    private RecordingSleeper $sleeper;

    private AtomicFile $subject;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/freedsx_atomic_file_' . uniqid(
            '',
            true,
        );
        mkdir($this->directory);
        $this->path = $this->directory . '/file';
        $this->sleeper = new RecordingSleeper();
        $this->subject = AtomicFile::fromPath(
            $this->path,
            $this->sleeper,
        );
    }

    protected function tearDown(): void
    {
        chmod(
            $this->directory,
            0755,
        );
        @rmdir($this->path);

        foreach ($this->filesInDirectory() as $file) {
            @unlink($this->directory . '/' . $file);
        }
        @rmdir($this->directory);
    }

    public function test_it_replaces_what_the_file_held(): void
    {
        file_put_contents(
            $this->path,
            'first',
        );

        $this->subject->replaceContents('second');

        self::assertSame(
            'second',
            file_get_contents($this->path),
        );
    }

    public function test_the_replaced_file_is_readable_only_by_its_owner(): void
    {
        if (OperatingSystem::isWindows()) {
            self::markTestSkipped('Windows does not keep unix file permissions.');
        }

        $this->subject->replaceContents('contents');

        self::assertSame(
            0600,
            fileperms($this->path) & 0777,
        );
    }

    public function test_it_leaves_no_temporary_file_behind(): void
    {
        $this->subject->replaceContents('contents');

        self::assertSame(
            ['file'],
            $this->filesInDirectory(),
        );
    }

    public function test_the_temporary_file_never_reuses_a_name_another_user_could_plant(): void
    {
        $planted = [
            $this->path . '.tmp',
            $this->path . '.' . getmypid() . '.tmp',
        ];
        foreach ($planted as $file) {
            file_put_contents(
                $file,
                'planted',
            );
        }

        $this->subject->replaceContents('contents');

        self::assertSame(
            ['planted', 'planted', 'contents'],
            [
                file_get_contents($planted[0]),
                file_get_contents($planted[1]),
                file_get_contents($this->path),
            ],
        );
    }

    public function test_a_file_in_a_missing_directory_cannot_be_replaced(): void
    {
        $subject = AtomicFile::fromPath($this->directory . '/missing/file');

        $this->expectException(FileException::class);

        $subject->replaceContents('contents');
    }

    public function test_a_directory_it_cannot_write_to_is_refused_rather_than_written_elsewhere(): void
    {
        if (OperatingSystem::isWindows() || (function_exists('posix_geteuid') && posix_geteuid() === 0)) {
            self::markTestSkipped('Directory permissions do not keep this user out.');
        }
        $name = basename($this->directory);
        $subject = AtomicFile::fromPath($this->directory . '/' . $name);
        chmod(
            $this->directory,
            0555,
        );

        try {
            $subject->replaceContents('contents');
            self::fail('A directory it cannot write to should have refused the replacement.');
        } catch (FileException) {
        }

        self::assertSame(
            [],
            glob(sys_get_temp_dir() . '/' . $name . '.*') ?: [],
        );
    }

    public function test_a_replacement_that_cannot_be_moved_into_place_leaves_no_temporary_file(): void
    {
        mkdir($this->path);

        try {
            $this->subject->replaceContents('contents');
            self::fail('A directory at the path should have refused the replacement.');
        } catch (FileException) {
        }

        self::assertSame(
            ['file'],
            $this->filesInDirectory(),
        );
    }

    public function test_removing_a_file_that_is_already_gone_does_not_pause(): void
    {
        $this->subject->remove();

        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    public function test_a_file_that_cannot_be_removed_on_windows_is_retried_with_doubling_pauses_up_to_a_ceiling(): void
    {
        if (!OperatingSystem::isWindows()) {
            self::markTestSkipped('Removal is only retried on Windows.');
        }

        self::assertSame(
            [0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.32],
            $this->pausesWhileRemovingADirectory(),
        );
    }

    public function test_a_file_that_cannot_be_removed_elsewhere_fails_without_pausing(): void
    {
        if (OperatingSystem::isWindows()) {
            self::markTestSkipped('Removal is retried on Windows.');
        }

        self::assertSame(
            [],
            $this->pausesWhileRemovingADirectory(),
        );
    }

    /**
     * @return list<float>
     */
    private function pausesWhileRemovingADirectory(): array
    {
        mkdir($this->path);

        try {
            $this->subject->remove();
            self::fail('A directory at the path should not have been removable.');
        } catch (FileException) {
        }

        return $this->sleeper->durations;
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

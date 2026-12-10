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

use ErrorException;
use FreeDSx\Ldap\Server\System\Files\AppendOnlyFile;
use FreeDSx\Ldap\Server\System\Files\FileException;
use PHPUnit\Framework\TestCase;

final class AppendOnlyFileTest extends TestCase
{
    private string $path;

    private AppendOnlyFile $subject;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'append-test-',
        );
        self::assertIsString($path);
        $this->path = $path;
        $this->subject = AppendOnlyFile::fromPath($this->path);
    }

    protected function tearDown(): void
    {
        @unlink($this->path);
        @unlink($this->rotatedPath());
    }

    public function test_it_appends_after_what_the_file_already_holds(): void
    {
        file_put_contents(
            $this->path,
            "existing\n",
        );

        $this->subject->append("first\n");
        $this->subject->append("second\n");

        self::assertSame(
            "existing\nfirst\nsecond\n",
            file_get_contents($this->path),
        );
    }

    public function test_it_starts_a_new_file_once_the_old_one_is_moved_away(): void
    {
        $this->subject->append("first\n");
        rename(
            $this->path,
            $this->rotatedPath(),
        );

        $this->subject->append("second\n");

        self::assertSame(
            ["first\n", "second\n"],
            [
                file_get_contents($this->rotatedPath()),
                file_get_contents($this->path),
            ],
        );
    }

    public function test_it_appends_to_the_file_that_replaced_the_one_it_held(): void
    {
        $this->subject->append("first\n");
        rename(
            $this->path,
            $this->rotatedPath(),
        );
        touch($this->path);

        $this->subject->append("second\n");

        self::assertSame(
            ["first\n", "second\n"],
            [
                file_get_contents($this->rotatedPath()),
                file_get_contents($this->path),
            ],
        );
    }

    public function test_it_recreates_a_moved_away_file_when_every_warning_throws(): void
    {
        $this->subject->append("first\n");
        rename(
            $this->path,
            $this->rotatedPath(),
        );
        set_error_handler(static function (
            int $level,
            string $message,
        ): never {
            throw new ErrorException(
                $message,
                0,
                $level,
            );
        });

        try {
            $this->subject->append("second\n");
        } finally {
            restore_error_handler();
        }

        self::assertSame(
            "second\n",
            file_get_contents($this->path),
        );
    }

    public function test_a_clone_keeps_appending_after_the_original_reopens(): void
    {
        $this->subject->append("first\n");
        $clone = clone $this->subject;
        rename(
            $this->path,
            $this->rotatedPath(),
        );

        $this->subject->append("second\n");
        $clone->append("third\n");

        self::assertSame(
            "second\nthird\n",
            file_get_contents($this->path),
        );
    }

    public function test_it_throws_with_the_reason_when_the_file_cannot_be_opened(): void
    {
        $subject = AppendOnlyFile::fromPath(sys_get_temp_dir());

        $this->expectException(FileException::class);
        $this->expectExceptionMessage('Failed to open stream');

        $subject->append("first\n");
    }

    private function rotatedPath(): string
    {
        return $this->path . '.1';
    }
}

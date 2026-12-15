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

use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Server\System\Files\TemporaryFile;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresOperatingSystemTrait;

final class TemporaryFileTest extends TestCase
{
    use RequiresOperatingSystemTrait;

    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/freedsx_temporary_file_' . uniqid(
            '',
            true,
        );
        mkdir($this->directory);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->directory . '/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->directory);
    }

    public function test_it_creates_an_empty_file_in_the_directory_named_with_the_prefix(): void
    {
        $path = TemporaryFile::createIn(
            $this->directory,
            'prefix.',
        );

        self::assertSame(
            realpath($this->directory),
            realpath(dirname($path)),
        );
        self::assertStringStartsWith(
            'prefix.',
            basename($path),
        );
        self::assertSame(
            '',
            file_get_contents($path),
        );
    }

    public function test_each_file_gets_its_own_name(): void
    {
        $first = TemporaryFile::createIn(
            $this->directory,
            'prefix.',
        );
        $second = TemporaryFile::createIn(
            $this->directory,
            'prefix.',
        );

        self::assertNotSame(
            $first,
            $second,
        );
    }

    public function test_the_file_is_readable_only_by_its_owner(): void
    {
        $this->requireUnix('Windows does not keep unix file permissions.');

        $path = TemporaryFile::createIn(
            $this->directory,
            'prefix.',
        );

        self::assertSame(
            0600,
            fileperms($path) & 0777,
        );
    }

    public function test_a_long_prefix_is_cut_to_keep_the_name_within_file_name_limits(): void
    {
        $path = TemporaryFile::createIn(
            $this->directory,
            str_repeat(
                'a',
                250,
            ),
        );

        self::assertSame(
            str_repeat(
                'a',
                63,
            ),
            substr(
                basename($path),
                0,
                -16,
            ),
        );
    }

    public function test_a_trailing_separator_on_the_directory_is_not_doubled(): void
    {
        $path = TemporaryFile::createIn(
            $this->directory . '/',
            'prefix.',
        );

        self::assertStringStartsWith(
            $this->directory . DIRECTORY_SEPARATOR . 'prefix.',
            $path,
        );
    }

    public function test_a_file_in_a_missing_directory_cannot_be_created(): void
    {
        $this->expectException(FileException::class);

        TemporaryFile::createIn(
            $this->directory . '/missing',
            'prefix.',
        );
    }
}

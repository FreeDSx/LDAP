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
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use PHPUnit\Framework\TestCase;

final class SharedFileTest extends TestCase
{
    public function test_what_is_written_through_one_handle_is_read_through_the_others(): void
    {
        [$first, $second, $third] = SharedFile::openForEach(3);
        $first->write(
            0,
            'abcd',
        );
        $readBefore = $third->read(
            0,
            4,
        );
        $second->write(
            1,
            'XY',
        );

        self::assertSame(
            ['abcd', 'aXYd'],
            [
                $readBefore,
                $third->read(
                    0,
                    4,
                ),
            ],
        );
    }

    public function test_a_file_opened_by_its_path_keeps_what_it_holds_when_it_is_filled_up(): void
    {
        $created = SharedFile::create();
        $created->write(
            0,
            'abcd',
        );

        $opened = SharedFile::open($created->path());
        $opened->fillTo(6);
        $opened->fillTo(2);

        self::assertSame(
            "abcd\0\0",
            $created->read(
                0,
                6,
            ),
        );
    }

    public function test_a_created_file_is_deleted_once_it_is_closed(): void
    {
        $created = SharedFile::create();
        $path = $created->path();
        $existsWhileOpen = is_file($path);

        unset($created);
        clearstatcache();

        self::assertSame(
            [true, false],
            [
                $existsWhileOpen,
                is_file($path),
            ],
        );
    }

    public function test_reading_more_than_the_file_holds_is_refused(): void
    {
        [$file] = SharedFile::openForEach(1);
        $file->write(
            0,
            'abcd',
        );

        $this->expectException(FileException::class);

        $file->read(
            2,
            3,
        );
    }
}

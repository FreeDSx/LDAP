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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemas;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_column;

final class StoredSchemasTest extends TestCase
{
    public function test_the_sets_are_read_in_the_order_of_their_names(): void
    {
        $sets = self::setsOf(
            SchemaSetFixture::entry('zebra'),
            SchemaSetFixture::entry('acme'),
        )->read();

        self::assertSame(
            ['acme', 'zebra'],
            array_column(
                $sets,
                'name',
            ),
        );
    }

    public function test_any_set_that_cannot_be_read_is_refused_by_its_dn(): void
    {
        $this->expectException(UnreadableEntryException::class);
        $this->expectExceptionMessage(SchemaSetFixture::dn('broken'));

        self::setsOf(
            SchemaSetFixture::entry('acme'),
            SchemaSetFixture::entry(
                'broken',
                ['( broken'],
            ),
        )->read();
    }

    private static function setsOf(Entry ...$entries): StoredSchemas
    {
        $storage = EntryFixture::inMemoryStorage(...$entries);

        return new StoredSchemas(
            $storage,
            $storage,
        );
    }
}

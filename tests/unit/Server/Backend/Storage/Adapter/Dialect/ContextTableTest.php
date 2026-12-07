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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ContextTable;
use PHPUnit\Framework\TestCase;

final class ContextTableTest extends TestCase
{
    public function test_each_table_is_named_by_its_value_and_keyed_by_its_owner(): void
    {
        self::assertSame(
            [
                'entry_attribute_values' => 'owner_entry_id',
                'entry_attribute_trigrams' => 'owner_entry_id',
            ],
            array_combine(
                array_map(
                    static fn(ContextTable $table): string => $table->value,
                    ContextTable::cases(),
                ),
                array_map(
                    static fn(ContextTable $table): string => $table->keyColumn(),
                    ContextTable::cases(),
                ),
            ),
        );
    }
}

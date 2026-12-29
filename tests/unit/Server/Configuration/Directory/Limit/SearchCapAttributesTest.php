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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Limit;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\SearchCapAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;
use FreeDSx\Ldap\Server\SearchLimits;
use PHPUnit\Framework\TestCase;

use function array_keys;

final class SearchCapAttributesTest extends TestCase
{
    public function test_every_cap_is_read_back_from_the_attribute_it_is_written_to(): void
    {
        $limits = new SearchLimits(
            maxSearchSize: 1,
            maxSearchTimeLimit: 2,
            maxSearchPageSize: 3,
            maxSearchLookthrough: 4,
            maxSearchPagedLookthrough: 5,
            maxPagingSessions: 6,
            maxLinkedValues: 7,
            maxSearchVlvLookthrough: 8,
        );
        $attributes = SearchCapAttributes::of($limits);

        self::assertSame(
            SearchCapAttributes::names(),
            array_keys($attributes),
        );
        self::assertEquals(
            $limits,
            new SearchLimits(...SearchCapAttributes::read(self::values($attributes))),
        );
    }

    public function test_only_the_caps_that_are_set_are_written(): void
    {
        self::assertSame(
            ['freeDSxLimitSize' => ['0']],
            SearchCapAttributes::of(new SearchLimits(maxSearchSize: 0)),
        );
    }

    public function test_a_cap_the_entry_does_not_hold_is_left_out(): void
    {
        self::assertSame(
            ['maxSearchLookthrough' => 0],
            SearchCapAttributes::read(self::values(['freeDSxLimitLookthrough' => ['0']])),
        );
    }

    public function test_a_value_that_is_no_cap_is_refused_naming_the_attribute(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('freeDSxLimitTime');

        SearchCapAttributes::read(self::values(['freeDSxLimitTime' => ['-1']]));
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    private static function values(array $attributes): SettingValues
    {
        return new SettingValues(Entry::fromArray(
            'cn=limits,cn=shared',
            $attributes,
        ));
    }
}

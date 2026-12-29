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

namespace Tests\Unit\FreeDSx\Ldap\Server;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\SearchLimits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SearchLimitsTest extends TestCase
{
    public function test_only_the_caps_that_are_set_are_listed(): void
    {
        self::assertSame(
            [
                'maxSearchSize' => 0,
                'maxLinkedValues' => 500,
            ],
            (new SearchLimits(
                maxSearchSize: 0,
                maxLinkedValues: 500,
            ))->caps(),
        );
    }

    public function test_a_negative_cap_is_refused_by_its_name(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The search limit "maxLinkedValues" cannot be negative.');

        (new SearchLimits(maxLinkedValues: -1))->assertNotNegative();
    }

    public function test_effective_paged_lookthrough_uses_the_paged_value_when_set(): void
    {
        $limits = new SearchLimits(
            maxSearchLookthrough: 5000,
            maxSearchPagedLookthrough: 100000,
        );

        self::assertSame(
            100000,
            $limits->effectivePagedLookthrough(),
        );
    }

    public function test_a_rule_naming_no_linked_value_limit_keeps_the_default_one(): void
    {
        $merged = (new SearchLimits(maxSearchSize: 10))->mergedOver(new SearchLimits(maxLinkedValues: 500));

        self::assertSame(
            500,
            $merged->maxLinkedValues(),
        );
    }

    public function test_a_rule_naming_a_linked_value_limit_overrides_the_default_one(): void
    {
        $merged = (new SearchLimits(maxLinkedValues: 0))->mergedOver(new SearchLimits(maxLinkedValues: 500));

        self::assertSame(
            0,
            $merged->maxLinkedValues(),
        );
    }

    public function test_effective_paged_lookthrough_falls_back_to_the_regular_value(): void
    {
        $limits = new SearchLimits(
            maxSearchLookthrough: 5000,
            maxSearchPagedLookthrough: 0,
        );

        self::assertSame(
            5000,
            $limits->effectivePagedLookthrough(),
        );
    }

    public function test_a_vlv_storage_read_looks_through_as_far_as_the_vlv_limit_when_set(): void
    {
        $limits = new SearchLimits(
            maxSearchLookthrough: 5000,
            maxSearchVlvLookthrough: 100000,
        );

        self::assertSame(
            100000,
            $limits->forVlvStorage()->maxSearchLookthrough(),
        );
    }

    public function test_a_vlv_storage_read_looks_through_as_far_as_the_regular_limit_without_a_vlv_one(): void
    {
        $limits = new SearchLimits(
            maxSearchLookthrough: 5000,
            maxSearchVlvLookthrough: 0,
        );

        self::assertSame(
            5000,
            $limits->forVlvStorage()->maxSearchLookthrough(),
        );
    }

    public function test_a_rule_naming_no_vlv_lookthrough_keeps_the_default_one(): void
    {
        $merged = (new SearchLimits(maxSearchSize: 10))->mergedOver(new SearchLimits(
            maxSearchLookthrough: 5000,
            maxSearchVlvLookthrough: 100000,
        ));

        self::assertSame(
            100000,
            $merged->forVlvStorage()->maxSearchLookthrough(),
        );
    }

    public function test_a_rule_naming_a_vlv_lookthrough_overrides_the_default_one(): void
    {
        $merged = (new SearchLimits(maxSearchVlvLookthrough: 50000))->mergedOver(new SearchLimits(
            maxSearchLookthrough: 5000,
            maxSearchVlvLookthrough: 100000,
        ));

        self::assertSame(
            50000,
            $merged->forVlvStorage()->maxSearchLookthrough(),
        );
    }

    #[DataProvider('walkLookthroughs')]
    public function test_a_vlv_walk_looks_through_no_further_than_the_stricter_lookthrough(
        int $regular,
        ?int $vlv,
        int $expected,
    ): void {
        $limits = new SearchLimits(
            maxSearchLookthrough: $regular,
            maxSearchVlvLookthrough: $vlv,
        );

        self::assertSame(
            $expected,
            $limits->forVlvWalk()->maxSearchLookthrough(),
        );
    }

    /**
     * @return iterable<string, array{int, ?int, int}>
     */
    public static function walkLookthroughs(): iterable
    {
        yield 'a vlv lookthrough above the regular one' => [
            5000,
            100000,
            5000,
        ];
        yield 'a vlv lookthrough below the regular one' => [
            5000,
            1000,
            1000,
        ];
        yield 'no regular lookthrough' => [
            0,
            20000,
            20000,
        ];
        yield 'no vlv lookthrough' => [
            5000,
            0,
            5000,
        ];
        yield 'an unset vlv lookthrough' => [
            5000,
            null,
            5000,
        ];
        yield 'no lookthrough at all' => [
            0,
            0,
            0,
        ];
    }
}

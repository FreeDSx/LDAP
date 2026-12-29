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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored\Limit;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\Limit\StoredSearchLimitRule;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\SearchLimits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_column;
use function usort;

final class StoredSearchLimitRuleTest extends TestCase
{
    /**
     * @param list<RuleSubject> $subjects
     */
    #[DataProvider('unusableProvider')]
    public function test_a_rule_the_server_could_not_hold_to_is_refused(
        int $order,
        array $subjects,
        SearchLimits $limits,
        string $reason,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($reason);

        new StoredSearchLimitRule(
            'a rule',
            $order,
            $subjects,
            $limits,
        );
    }

    /**
     * @return iterable<string, array{int, list<RuleSubject>, SearchLimits, string}>
     */
    public static function unusableProvider(): iterable
    {
        $limits = new SearchLimits(maxSearchSize: 3);

        yield 'a negative order' => [
            -1,
            [RuleSubject::anyone()],
            $limits,
            'zero or more',
        ];
        yield 'no subject' => [
            10,
            [],
            $limits,
            'must say who it is for',
        ];
        yield 'self' => [
            10,
            [RuleSubject::anonymous(), RuleSubject::self()],
            $limits,
            'cannot be for "self"',
        ];
        yield 'no limit' => [
            10,
            [RuleSubject::anyone()],
            new SearchLimits(),
            'must hold a limit',
        ];
        yield 'a negative limit' => [
            10,
            [RuleSubject::anyone()],
            new SearchLimits(maxSearchSize: -1),
            '"maxSearchSize" cannot be negative',
        ];
    }

    public function test_the_lowest_order_comes_first_and_the_name_settles_a_tie(): void
    {
        $rules = [
            self::rule(
                'b',
                order: 10,
            ),
            self::rule(
                'a',
                order: 20,
            ),
            self::rule(
                'a',
                order: 10,
            ),
        ];
        usort(
            $rules,
            StoredSearchLimitRule::compare(...),
        );

        self::assertSame(
            [
                ['a', 'b', 'a'],
                [10, 10, 20],
            ],
            [
                array_column(
                    $rules,
                    'name',
                ),
                array_column(
                    $rules,
                    'order',
                ),
            ],
        );
    }

    private static function rule(
        string $name,
        int $order,
    ): StoredSearchLimitRule {
        return new StoredSearchLimitRule(
            $name,
            $order,
            [RuleSubject::anyone()],
            new SearchLimits(maxSearchSize: 3),
        );
    }
}

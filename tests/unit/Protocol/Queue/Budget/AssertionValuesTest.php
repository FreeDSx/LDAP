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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Queue\Budget;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Budget\AssertionValues;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_filter;

final class AssertionValuesTest extends TestCase
{
    /**
     * @return iterable<string, array{LdapMessageRequest, list<string>}>
     */
    public static function assertionSourceProvider(): iterable
    {
        yield 'an equality filter' => [
            new LdapMessageRequest(
                7,
                Operations::search(Filters::equal(
                    'cn',
                    'a',
                )),
            ),
            ['a'],
        ];
        yield 'every substring fragment' => [
            new LdapMessageRequest(
                7,
                Operations::search(Filters::substring(
                    'cn',
                    'b',
                    'e',
                    'c',
                    'd',
                )),
            ),
            ['b', 'c', 'd', 'e'],
        ];
        yield 'an extensible match without an attribute' => [
            new LdapMessageRequest(
                7,
                Operations::search(Filters::extensible(
                    null,
                    'x',
                    '2.5.13.2',
                    true,
                )),
            ),
            ['x'],
        ];
        yield 'a filter nested under NOT and AND' => [
            new LdapMessageRequest(
                7,
                Operations::search(Filters::and(
                    Filters::present('cn'),
                    Filters::not(Filters::approximate(
                        'sn',
                        's',
                    )),
                )),
            ),
            ['s'],
        ];
        yield 'a compared value' => [
            new LdapMessageRequest(
                7,
                Operations::compare(
                    'cn=foo,dc=foo,dc=bar',
                    'cn',
                    'v',
                ),
            ),
            ['v'],
        ];
        yield 'an assertion control on a request without a filter' => [
            new LdapMessageRequest(
                7,
                Operations::delete('cn=foo,dc=foo,dc=bar'),
                Controls::assertion(Filters::greaterThanOrEqual(
                    'uidNumber',
                    '5',
                )),
            ),
            ['5'],
        ];
        yield 'a typedown target beside its filter' => [
            new LdapMessageRequest(
                7,
                Operations::search(Filters::lessThanOrEqual(
                    'sn',
                    'm',
                )),
                Controls::vlvAssertion(
                    0,
                    10,
                    't',
                ),
            ),
            ['m', 't'],
        ];
        yield 'a request asserting nothing' => [
            new LdapMessageRequest(
                7,
                Operations::search(Filters::present('cn')),
            ),
            [],
        ];
    }

    /**
     * @param list<string> $values
     */
    #[DataProvider('assertionSourceProvider')]
    public function test_it_finds_each_value_a_request_asserts(
        LdapMessageRequest $request,
        array $values,
    ): void {
        self::assertSame(
            $values,
            AssertionValues::of($request),
        );
    }

    public function test_each_value_is_keyed_by_the_attribute_whose_rules_prepare_it(): void
    {
        $request = new LdapMessageRequest(
            7,
            Operations::search(Filters::and(
                Filters::equal(
                    'cn',
                    'a',
                ),
                Filters::substring(
                    'sn',
                    'b',
                    null,
                ),
                Filters::extensible(
                    'mail',
                    'c',
                    null,
                ),
                Filters::extensible(
                    null,
                    'x',
                    '2.5.13.2',
                ),
                Filters::extensible(
                    'jpegPhoto',
                    'y',
                    '2.5.13.1',
                ),
            )),
            Controls::sort('uid'),
            Controls::vlvAssertion(
                0,
                10,
                't',
            ),
        );

        self::assertSame(
            [
                ['cn', 'a'],
                ['sn', 'b'],
                ['mail', 'c'],
                [null, 'x'],
                [null, 'y'],
                ['uid', 't'],
            ],
            self::describedPairsOf($request),
        );
    }

    /**
     * @return iterable<string, array{Control|null}>
     */
    public static function typedownWithoutAnAttributeRuleProvider(): iterable
    {
        yield 'no sort control' => [null];
        yield 'a sort key naming its own ordering rule' => [
            Controls::sort(new SortKey(
                'uid',
                false,
                '2.5.13.3',
            )),
        ];
    }

    #[DataProvider('typedownWithoutAnAttributeRuleProvider')]
    public function test_a_typedown_target_no_attribute_prepares_is_keyed_by_none(?Control $sorting): void
    {
        $request = new LdapMessageRequest(
            7,
            Operations::search(Filters::present('cn')),
            ...array_filter([
                $sorting,
                Controls::vlvAssertion(
                    0,
                    10,
                    't',
                ),
            ]),
        );

        self::assertSame(
            [[null, 't']],
            self::describedPairsOf($request),
        );
    }

    #[DataProvider('requestWithoutEvaluatedControlsProvider')]
    public function test_the_controls_of_a_request_that_never_evaluates_them_assert_nothing(
        RequestInterface $request,
    ): void {
        self::assertSame(
            [],
            AssertionValues::of(new LdapMessageRequest(
                7,
                $request,
                Controls::assertion(Filters::equal(
                    'cn',
                    'a',
                )),
            )),
        );
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function requestWithoutEvaluatedControlsProvider(): iterable
    {
        yield 'an unbind' => [new UnbindRequest()];
        yield 'an abandon' => [new AbandonRequest(2)];
    }

    /**
     * @return list<array{string|null, string}>
     */
    private static function describedPairsOf(LdapMessageRequest $request): array
    {
        $pairs = [];

        foreach (AssertionValues::describedOf($request) as $description => $value) {
            $pairs[] = [$description, $value];
        }

        return $pairs;
    }
}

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

use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Budget\AssertionValues;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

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
}

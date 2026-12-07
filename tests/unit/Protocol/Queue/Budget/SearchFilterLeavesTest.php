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
use FreeDSx\Ldap\Protocol\Queue\Budget\SearchFilterLeaves;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SearchFilterLeavesTest extends TestCase
{
    /**
     * @return iterable<string, array{LdapMessageRequest, int}>
     */
    public static function requestProvider(): iterable
    {
        yield 'a single leaf' => [
            new LdapMessageRequest(
                7,
                Operations::search(Filters::present('cn')),
            ),
            1,
        ];
        yield 'leaves under NOT, AND and OR, a substring counted once' => [
            new LdapMessageRequest(
                7,
                Operations::search(Filters::and(
                    Filters::not(Filters::equal(
                        'cn',
                        'a',
                    )),
                    Filters::or(
                        Filters::substring(
                            'sn',
                            'b',
                            'd',
                            'c',
                        ),
                        Filters::greaterThanOrEqual(
                            'uidNumber',
                            '5',
                        ),
                    ),
                )),
            ),
            3,
        ];
        yield 'an empty OR' => [
            new LdapMessageRequest(
                7,
                Operations::search(Filters::or()),
            ),
            0,
        ];
        yield 'a base read, which fetches its entry by name' => [
            new LdapMessageRequest(
                7,
                Operations::read('cn=foo,dc=foo,dc=bar'),
            ),
            0,
        ];
        yield 'an assertion control on a request that is not a search' => [
            new LdapMessageRequest(
                7,
                Operations::delete('cn=foo,dc=foo,dc=bar'),
                Controls::assertion(Filters::equal(
                    'cn',
                    'foo',
                )),
            ),
            0,
        ];
    }

    #[DataProvider('requestProvider')]
    public function test_it_counts_the_leaves_of_a_search_filter_only(
        LdapMessageRequest $request,
        int $leaves,
    ): void {
        self::assertSame(
            $leaves,
            SearchFilterLeaves::of($request),
        );
    }
}

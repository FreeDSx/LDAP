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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListQuerySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ListQuerySpecTest extends TestCase
{
    private SqlFilterResult $filter;

    protected function setUp(): void
    {
        $this->filter = new SqlFilterResult(
            '1 = 1',
            [],
        );
    }

    #[DataProvider('listsBeyondTheFiltersContextProvider')]
    public function test_it_refuses_a_filter_translated_for_a_naming_context_the_list_does_not_prune_to(
        ListScope $scope,
        ?int $namingContextId,
        string $message,
    ): void {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage($message);

        new ListQuerySpec(
            scope: $scope,
            filter: $this->filter->scopedTo(7),
            limit: null,
            namingContext: self::contextOf($namingContextId),
        );
    }

    public function test_only_a_subtree_at_its_naming_context_root_reads_the_whole_context(): void
    {
        self::assertSame(
            [
                true,
                false,
                false,
                false,
            ],
            [
                (new ListQuerySpec(
                    scope: self::subtreeOf('dc=example,dc=com'),
                    filter: null,
                    limit: null,
                    namingContext: new NamingContextScope(
                        7,
                        true,
                    ),
                ))->readsWholeContext(),
                (new ListQuerySpec(
                    scope: self::subtreeOf('ou=people,dc=example,dc=com'),
                    filter: null,
                    limit: null,
                    namingContext: self::contextOf(7),
                ))->readsWholeContext(),
                (new ListQuerySpec(
                    scope: new ListScope(
                        baseDn: new Dn('dc=example,dc=com'),
                        subtree: false,
                    ),
                    filter: null,
                    limit: null,
                    namingContext: new NamingContextScope(
                        7,
                        true,
                    ),
                ))->readsWholeContext(),
                (new ListQuerySpec(
                    scope: self::subtreeOf('dc=example,dc=com'),
                    filter: null,
                    limit: null,
                ))->readsWholeContext(),
            ],
        );
    }

    public function test_it_keeps_a_filter_translated_for_its_own_naming_context_or_for_none(): void
    {
        self::assertSame(
            [
                7,
                null,
            ],
            [
                (new ListQuerySpec(
                    scope: self::subtreeOf('dc=example,dc=com'),
                    filter: $this->filter->scopedTo(7),
                    limit: null,
                    namingContext: self::contextOf(7),
                ))->filter?->namingContextId,
                (new ListQuerySpec(
                    scope: self::subtreeOf('dc=example,dc=com'),
                    filter: $this->filter,
                    limit: null,
                    namingContext: self::contextOf(7),
                ))->filter?->namingContextId,
            ],
        );
    }

    /**
     * @return Generator<string, array{ListScope, ?int, string}>
     */
    public static function listsBeyondTheFiltersContextProvider(): Generator
    {
        yield 'another naming context' => [
            self::subtreeOf('dc=example,dc=com'),
            8,
            'A filter translated for naming context 7 cannot list within naming context 8.',
        ];
        yield 'a subtree spanning every context' => [
            self::subtreeOf('dc=example,dc=com'),
            null,
            'A filter translated for naming context 7 cannot list across naming contexts.',
        ];
        yield 'one level below the base' => [
            new ListScope(
                baseDn: new Dn('dc=example,dc=com'),
                subtree: false,
            ),
            7,
            'A filter translated for naming context 7 cannot list across naming contexts.',
        ];
        yield 'the root' => [
            self::subtreeOf(''),
            7,
            'A filter translated for naming context 7 cannot list across naming contexts.',
        ];
    }

    private static function subtreeOf(string $base): ListScope
    {
        return new ListScope(
            baseDn: new Dn($base),
            subtree: true,
        );
    }

    private static function contextOf(?int $key): ?NamingContextScope
    {
        return $key === null
            ? null
            : new NamingContextScope(
                $key,
                false,
            );
    }
}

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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Concern\Query;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Decoder\Filter\FilterDecoder;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;

/**
 * Filters at the item limit, answered by a server with PHP's default memory limit.
 */
trait WideFilterTestsTrait
{
    public function testAnOrAtTheItemLimitMatchesTheEntriesItNames(): void
    {
        $this->startWideFilterServer();
        $items = $this->absentUidItems(FilterDecoder::MAX_ITEMS - 1);
        $items[500] = Filters::equal(
            'uid',
            'wide-1',
        );
        $items[] = Filters::equal(
            'uid',
            'wide-3',
        );

        self::assertEqualsCanonicalizing(
            [
                'uid=wide-1,ou=wide,dc=foo,dc=bar',
                'uid=wide-3,ou=wide,dc=foo,dc=bar',
            ],
            $this->wideSearch(Filters::or(...$items)),
        );
    }

    public function testAnOrAtTheItemLimitOfItemsThatDoNotMergeMatchesTheEntriesItNames(): void
    {
        $this->startWideFilterServer();
        $items = array_map(
            static fn(int $i): FilterInterface => Filters::greaterThanOrEqual(
                'cn',
                "zzz-{$i}",
            ),
            range(
                1,
                FilterDecoder::MAX_ITEMS - 2,
            ),
        );

        self::assertEqualsCanonicalizing(
            [
                'uid=wide-1,ou=wide,dc=foo,dc=bar',
                'uid=wide-3,ou=wide,dc=foo,dc=bar',
            ],
            $this->wideSearch(Filters::or(
                Filters::equal(
                    'uid',
                    'wide-1',
                ),
                Filters::equal(
                    'uid',
                    'wide-3',
                ),
                ...$items,
            )),
        );
    }

    public function testAnAndAtTheItemLimitMatchesTheEntriesItLeavesIn(): void
    {
        $this->startWideFilterServer();
        $items = array_map(
            static fn(FilterInterface $item): FilterInterface => Filters::not($item),
            $this->absentUidItems(FilterDecoder::MAX_ITEMS - 2),
        );

        self::assertEqualsCanonicalizing(
            [
                'uid=wide-1,ou=wide,dc=foo,dc=bar',
                'uid=wide-3,ou=wide,dc=foo,dc=bar',
            ],
            $this->wideSearch(Filters::and(
                Filters::equal(
                    'objectClass',
                    'inetOrgPerson',
                ),
                Filters::not(Filters::equal(
                    'uid',
                    'wide-2',
                )),
                ...$items,
            )),
        );
    }

    public function testAnAndOfNegationsAloneAtTheItemLimitMatchesTheEntriesItLeavesIn(): void
    {
        $this->startWideFilterServer();
        $items = array_map(
            static fn(FilterInterface $item): FilterInterface => Filters::not($item),
            $this->absentUidItems(FilterDecoder::MAX_ITEMS - 1),
        );

        self::assertEqualsCanonicalizing(
            [
                'ou=wide,dc=foo,dc=bar',
                'uid=wide-1,ou=wide,dc=foo,dc=bar',
                'uid=wide-3,ou=wide,dc=foo,dc=bar',
            ],
            $this->wideSearch(Filters::and(
                Filters::not(Filters::equal(
                    'uid',
                    'wide-2',
                )),
                ...$items,
            )),
        );
    }

    public function testAnAndOfMoreRangesThanStorageChecksMatchesTheSameEntriesOnEveryReadPath(): void
    {
        $this->startWideFilterServer();

        self::assertSame(
            $this->onEveryReadPath([
                'uid=wide-1,ou=wide,dc=foo,dc=bar',
                'uid=wide-3,ou=wide,dc=foo,dc=bar',
            ]),
            $this->readOnEveryPath(Filters::and(
                ...$this->rangeItems(
                    'sn',
                    'a',
                ),
                ...[
                    Filters::not(Filters::equal(
                        'uid',
                        'wide-2',
                    )),
                ],
            )),
        );
    }

    public function testAnOrOfMoreRangesThanStorageChecksMatchesTheSameEntriesOnEveryReadPath(): void
    {
        $this->startWideFilterServer();

        self::assertSame(
            $this->onEveryReadPath([
                'uid=wide-1,ou=wide,dc=foo,dc=bar',
                'uid=wide-3,ou=wide,dc=foo,dc=bar',
            ]),
            $this->readOnEveryPath(Filters::or(
                ...$this->rangeItems(
                    'cn',
                    'zzz-',
                ),
                ...[
                    Filters::equal(
                        'uid',
                        'wide-1',
                    ),
                    Filters::equal(
                        'uid',
                        'wide-3',
                    ),
                ],
            )),
        );
    }

    public function testAnOrHoldingAnAndOfMoreRangesThanStorageChecksMatchesTheSameEntriesOnEveryReadPath(): void
    {
        $this->startWideFilterServer();

        self::assertSame(
            $this->onEveryReadPath([
                'uid=wide-1,ou=wide,dc=foo,dc=bar',
                'uid=wide-3,ou=wide,dc=foo,dc=bar',
            ]),
            $this->readOnEveryPath(Filters::or(
                Filters::and(
                    ...$this->rangeItems(
                        'sn',
                        'a',
                    ),
                    ...[
                        Filters::equal(
                            'uid',
                            'wide-1',
                        ),
                    ],
                ),
                Filters::equal(
                    'uid',
                    'wide-3',
                ),
            )),
        );
    }

    /**
     * The arguments that route the server at the backend under test.
     *
     * @return list<string>
     */
    abstract protected static function storageExtraArgs(): array;

    private function startWideFilterServer(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--memory-limit=128M',
            ],
        );
        $this->authenticateUser();

        $this->asAdmin(static function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'ou=wide,dc=foo,dc=bar',
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'wide',
                ],
            ));

            foreach (['wide-1', 'wide-2', 'wide-3'] as $uid) {
                $admin->create(Entry::fromArray(
                    "uid={$uid},ou=wide,dc=foo,dc=bar",
                    [
                        'objectClass' => 'inetOrgPerson',
                        'uid' => $uid,
                        'cn' => $uid,
                        'sn' => 'Wide',
                    ],
                ));
            }
        });
    }

    /**
     * @return list<FilterInterface>
     */
    private function absentUidItems(int $count): array
    {
        return array_map(
            static fn(int $i): FilterInterface => Filters::equal(
                'uid',
                "absent-{$i}",
            ),
            range(
                1,
                $count,
            ),
        );
    }

    /**
     * A hundred ranges on the attribute from the prefix, more than storage checks in SQL.
     *
     * @return list<FilterInterface>
     */
    private function rangeItems(
        string $attribute,
        string $prefix,
    ): array {
        return array_map(
            static fn(int $i): FilterInterface => Filters::greaterThanOrEqual(
                $attribute,
                "{$prefix}{$i}",
            ),
            range(
                1,
                100,
            ),
        );
    }

    /**
     * @param list<string> $entryDNs
     * @return array<string, list<string>>
     */
    private function onEveryReadPath(array $entryDNs): array
    {
        return [
            'subtree' => $entryDNs,
            'one level' => $entryDNs,
            'sorted' => $entryDNs,
        ];
    }

    /**
     * The entries the filter matches below the base read as a subtree, at one level, and sorted by name.
     *
     * @return array<string, list<string>>
     */
    private function readOnEveryPath(FilterInterface $filter): array
    {
        $subtree = $this->wideSearch($filter);
        $oneLevel = $this->searchedDNs($this->wideRequest($filter)->useSingleLevelScope());
        sort($subtree);
        sort($oneLevel);

        return [
            'subtree' => $subtree,
            'one level' => $oneLevel,
            'sorted' => $this->searchedDNs(
                $this->wideRequest($filter)->useSubtreeScope(),
                Controls::sort(SortKey::ascending('cn')),
            ),
        ];
    }

    /**
     * @return array<string>
     */
    private function wideSearch(FilterInterface $filter): array
    {
        return $this->searchedDNs($this->wideRequest($filter)->useSubtreeScope());
    }

    private function wideRequest(FilterInterface $filter): SearchRequest
    {
        return Operations::search(
            $filter,
            '1.1',
        )->base('ou=wide,dc=foo,dc=bar');
    }

    /**
     * @return list<string>
     */
    private function searchedDNs(
        SearchRequest $request,
        Control ...$controls,
    ): array {
        return array_values(array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            $this->ldapClient()->search(
                $request,
                ...$controls,
            )->toArray(),
        ));
    }
}

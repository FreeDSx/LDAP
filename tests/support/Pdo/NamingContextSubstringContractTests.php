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

namespace Tests\Support\FreeDSx\Ldap\Pdo;

use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;

use function array_unique;
use function array_values;
use function preg_match_all;

/**
 * How a store reads its substring index within a search's naming context and keeps it there as entries move.
 *
 * @mixin \PHPUnit\Framework\TestCase
 */
trait NamingContextSubstringContractTests
{
    use PdoListFixtureTrait;

    private EntryLister $subject;

    public function test_a_substring_search_reads_the_index_within_its_own_naming_context(): void
    {
        $this->storeNamed(
            'cn=upheld,dc=example,dc=com',
            'upheld',
        );
        $this->storeNamed(
            'cn=plain,dc=example,dc=com',
            'plain',
        );
        $this->storeOtherHolders();

        self::assertSame(
            [
                ['cn=upheld,dc=example,dc=com'],
                [true],
            ],
            [
                $this->search(
                    self::BASE,
                    self::containsHeld(),
                ),
                $this->substringReadScoping(),
            ],
        );
    }

    public function test_a_root_based_substring_search_reads_the_index_across_every_context(): void
    {
        $this->storeNamed(
            'cn=upheld,dc=example,dc=com',
            'upheld',
        );
        $this->storeOtherHolders(1);

        self::assertSame(
            [
                [
                    'cn=upheld,dc=example,dc=com',
                    'cn=n0held,o=other',
                ],
                [false],
            ],
            [
                $this->search(
                    '',
                    self::containsHeld(),
                ),
                $this->substringReadScoping(),
            ],
        );
    }

    public function test_a_one_level_substring_search_reads_the_index_across_every_context(): void
    {
        $this->storeNamed(
            'cn=upheld,dc=example,dc=com',
            'upheld',
        );
        $this->store(
            'ou=people,dc=example,dc=com',
            new Attribute(
                'ou',
                'people',
            ),
        );
        $this->storeNamed(
            'cn=deepheld,ou=people,dc=example,dc=com',
            'deepheld',
        );
        $this->storeOtherHolders(1);

        self::assertSame(
            [
                ['cn=upheld,dc=example,dc=com'],
                [false],
            ],
            [
                $this->search(
                    self::BASE,
                    self::containsHeld(),
                    subtree: false,
                ),
                $this->substringReadScoping(),
            ],
        );
    }

    public function test_a_sorted_substring_search_reads_the_index_within_its_own_naming_context(): void
    {
        $this->storeNamed(
            'cn=upheld,dc=example,dc=com',
            'upheld',
        );
        $this->storeNamed(
            'cn=heldfast,dc=example,dc=com',
            'heldfast',
        );
        $this->storeOtherHolders();

        self::assertSame(
            [
                [
                    'cn=heldfast,dc=example,dc=com',
                    'cn=upheld,dc=example,dc=com',
                ],
                [true],
            ],
            [
                self::dnsOf($this->subject->list(self::sortedByCn(self::containsHeld()))),
                $this->substringReadScoping(),
            ],
        );
    }

    public function test_a_count_leaves_a_substring_filter_to_reading_and_never_reads_the_index(): void
    {
        $this->storeNamed(
            'cn=upheld,dc=example,dc=com',
            'upheld',
        );
        $this->storeOtherHolders();

        self::assertSame(
            [
                null,
                null,
                [],
            ],
            [
                $this->subject->countListed(self::sortedByCn(self::containsHeld())),
                $this->subject->countAhead(
                    self::sortedByCn(self::containsHeld()),
                    'z',
                ),
                $this->substringReadScoping(),
            ],
        );
    }

    public function test_a_substring_search_after_a_move_across_contexts_finds_the_entry_and_its_descendants(): void
    {
        $this->storeNamed(
            'ou=movable,dc=example,dc=com',
            'baseheld',
        );
        $this->storeNamed(
            'cn=leafheld,ou=movable,dc=example,dc=com',
            'leafheld',
        );
        $this->storeNamed(
            'cn=keep,ou=movable,dc=example,dc=com',
            'keep',
        );
        $this->store(
            'o=acme',
            new Attribute(
                'o',
                'acme',
            ),
        );

        $this->storage->renameSubtree(
            new Dn('ou=movable,dc=example,dc=com'),
            new Dn('ou=movable,o=acme'),
        );

        self::assertSame(
            [
                [
                    'ou=movable,o=acme',
                    'cn=leafheld,ou=movable,o=acme',
                ],
                [true],
            ],
            [
                $this->search(
                    'o=acme',
                    self::containsHeld(),
                ),
                $this->substringReadScoping(),
            ],
        );
    }

    public function test_a_substring_search_after_an_adoption_finds_the_adopted_entry(): void
    {
        $this->storeNamed(
            'cn=earlyheld,o=acme',
            'earlyheld',
        );
        $this->storeNamed(
            'cn=plain,o=acme',
            'plain',
        );
        $this->store(
            'o=acme',
            new Attribute(
                'o',
                'acme',
            ),
        );

        self::assertSame(
            [
                ['cn=earlyheld,o=acme'],
                [true],
            ],
            [
                $this->search(
                    'o=acme',
                    Filters::endsWith(
                        'cn',
                        'held',
                    ),
                ),
                $this->substringReadScoping(),
            ],
        );
    }

    public function test_a_substring_search_after_a_write_moves_an_entrys_context_finds_it_and_what_it_carries(): void
    {
        $this->storeNamed(
            'cn=xheld,ou=mid,o=top',
            'xheld',
        );
        $this->storeNamed(
            'cn=cheld,cn=xheld,ou=mid,o=top',
            'cheld',
        );
        $this->storeNamed(
            'cn=dheld,ou=gap,cn=xheld,ou=mid,o=top',
            'dheld',
        );
        $this->store(
            'o=top',
            new Attribute(
                'o',
                'top',
            ),
        );

        $this->storeNamed(
            'cn=xheld,ou=mid,o=top',
            'xheld',
            new Attribute(
                'description',
                'changed',
            ),
        );

        self::assertSame(
            [
                [
                    'cn=xheld,ou=mid,o=top',
                    'cn=cheld,cn=xheld,ou=mid,o=top',
                    'cn=dheld,ou=gap,cn=xheld,ou=mid,o=top',
                ],
                [true],
            ],
            [
                $this->search(
                    'o=top',
                    self::containsHeld(),
                ),
                $this->substringReadScoping(),
            ],
        );
    }

    public function test_a_substring_search_after_an_indexed_value_changes_finds_the_entry_by_it(): void
    {
        $this->storeNamed(
            'cn=plain,dc=example,dc=com',
            'plain',
        );
        $this->storeOtherHolders();

        $this->store(
            'cn=plain,dc=example,dc=com',
            new Attribute(
                'cn',
                'plain',
                'nowheld',
            ),
        );

        self::assertSame(
            [
                ['cn=plain,dc=example,dc=com'],
                [true],
            ],
            [
                $this->search(
                    self::BASE,
                    self::containsHeld(),
                ),
                $this->substringReadScoping(),
            ],
        );
    }

    public function test_a_substring_search_after_a_write_moves_an_entry_and_changes_its_indexed_value_finds_it(): void
    {
        $this->storeNamed(
            'cn=x,ou=mid,o=top',
            'x',
        );
        $this->store(
            'o=top',
            new Attribute(
                'o',
                'top',
            ),
        );

        $this->store(
            'cn=x,ou=mid,o=top',
            new Attribute(
                'cn',
                'x',
                'xheld',
            ),
        );

        self::assertSame(
            [
                ['cn=x,ou=mid,o=top'],
                [true],
            ],
            [
                $this->search(
                    'o=top',
                    self::containsHeld(),
                ),
                $this->substringReadScoping(),
            ],
        );
    }

    public function test_a_composite_holding_a_substring_reads_the_index_within_its_own_naming_context(): void
    {
        $this->storeNamed(
            'cn=upheld,dc=example,dc=com',
            'upheld',
        );
        $this->storeNamed(
            'cn=plain,dc=example,dc=com',
            'plain',
            new Attribute(
                'sn',
                'surname',
            ),
        );
        $this->storeOtherHolders();

        self::assertSame(
            [
                [
                    'cn=upheld,dc=example,dc=com',
                    'cn=plain,dc=example,dc=com',
                ],
                [true],
            ],
            [
                $this->search(
                    self::BASE,
                    Filters::or(
                        self::containsHeld(),
                        Filters::equal(
                            'sn',
                            'surname',
                        ),
                    ),
                ),
                $this->substringReadScoping(),
            ],
        );
    }

    private static function containsHeld(): FilterInterface
    {
        return Filters::contains(
            'cn',
            'held',
        );
    }

    private static function sortedByCn(FilterInterface $filter): StorageListOptions
    {
        return new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(self::BASE),
                subtree: true,
            ),
            filter: $filter,
            sortKeys: [new SortKey('cn')],
        );
    }

    /**
     * Whether each recorded substring index read was within a naming context, once per distinct answer.
     *
     * @return list<bool>
     */
    private function substringReadScoping(): array
    {
        $scoping = [];

        foreach ($this->pdo->runsMatching('entry_attribute_') as $run) {
            preg_match_all(
                '/t\.trigram (?:IN \([?, ]+\)|= \?)( AND t\.naming_context_id = \d+)?'
                    . '|WHERE (s\.naming_context_id = \d+ AND )?s\.attr_name_lower = \?\s+AND s\.rowid IN/',
                $run,
                $reads,
                PREG_SET_ORDER,
            );
            foreach ($reads as $read) {
                $scoping[] = ($read[1] ?? '') !== '' || ($read[2] ?? '') !== '';
            }
        }

        return array_values(array_unique($scoping));
    }

    /**
     * A sibling context whose every entry holds the fragment the searches look for.
     */
    private function storeOtherHolders(int $entries = 20): void
    {
        $this->store(
            'o=other',
            new Attribute(
                'o',
                'other',
            ),
        );
        for ($i = 0; $i < $entries; $i++) {
            $this->storeNamed(
                "cn=n{$i}held,o=other",
                "n{$i}held",
            );
        }
    }

    /**
     * Stores an entry whose cn and uid both hold the name, alongside any other attributes given.
     */
    private function storeNamed(
        string $dn,
        string $name,
        Attribute ...$attributes,
    ): void {
        $this->store(
            $dn,
            new Attribute(
                'cn',
                $name,
            ),
            new Attribute(
                'uid',
                $name,
            ),
            ...$attributes,
        );
    }

    /**
     * @return list<string>
     */
    private function search(
        string $base,
        FilterInterface $filter,
        bool $subtree = true,
    ): array {
        return self::dnsOf($this->subject->list(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn($base),
                subtree: $subtree,
            ),
            filter: $filter,
        )));
    }
}

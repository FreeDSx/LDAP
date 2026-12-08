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

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\EntryIndexReindexer;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;

use function array_map;
use function array_unique;
use function array_values;
use function count;
use function preg_match_all;
use function str_contains;

/**
 * How a store keeps each entry in its naming context as it is written, and prunes a subtree search to that context.
 *
 * @mixin \PHPUnit\Framework\TestCase
 */
trait NamingContextScopingContractTests
{
    use PdoListFixtureTrait;

    private EntryLister $subject;

    public function test_a_subtree_search_prunes_to_its_own_naming_context(): void
    {
        $this->store(
            'cn=here,dc=example,dc=com',
            new Attribute(
                'cn',
                'here',
            ),
        );
        $this->store(
            'o=other',
            new Attribute(
                'o',
                'other',
            ),
        );
        $this->store(
            'cn=there,o=other',
            new Attribute(
                'cn',
                'there',
            ),
        );

        $found = $this->search(
            'dc=example,dc=com',
            Filters::present('cn'),
        );

        self::assertSame(
            ['cn=here,dc=example,dc=com'],
            $found,
        );
        self::assertNotEmpty($this->pdo->runsMatching('naming_context_id = ?'));
    }

    public function test_a_subtree_search_returns_the_same_entries_whatever_a_sibling_context_holds(): void
    {
        $this->store(
            'cn=here,dc=example,dc=com',
            new Attribute(
                'cn',
                'match',
            ),
        );
        $this->store(
            'o=other',
            new Attribute(
                'o',
                'other',
            ),
        );
        for ($i = 0; $i < 50; $i++) {
            $this->store(
                "cn=n$i,o=other",
                new Attribute(
                    'cn',
                    'match',
                ),
            );
        }

        self::assertSame(
            ['cn=here,dc=example,dc=com'],
            $this->search(
                'dc=example,dc=com',
                Filters::equal(
                    'cn',
                    'match',
                ),
            ),
        );
    }

    public function test_a_root_based_search_spans_every_naming_context(): void
    {
        $this->store(
            'cn=here,dc=example,dc=com',
            new Attribute(
                'cn',
                'both',
            ),
        );
        $this->store(
            'o=other',
            new Attribute(
                'o',
                'other',
            ),
        );
        $this->store(
            'cn=there,o=other',
            new Attribute(
                'cn',
                'both',
            ),
        );

        self::assertSame(
            [
                'cn=here,dc=example,dc=com',
                'cn=there,o=other',
            ],
            $this->search(
                '',
                Filters::equal(
                    'cn',
                    'both',
                ),
            ),
        );
    }

    public function test_an_entry_stored_before_its_root_is_found_under_its_declared_context(): void
    {
        $this->store(
            'cn=early,o=acme',
            new Attribute(
                'cn',
                'early',
            ),
        );
        $this->store(
            'o=acme',
            new Attribute(
                'o',
                'acme',
            ),
        );

        self::assertSame(
            ['cn=early,o=acme'],
            $this->search(
                'o=acme',
                Filters::present('cn'),
            ),
        );
    }

    public function test_a_subtree_moved_across_contexts_is_found_under_its_new_context(): void
    {
        $this->store(
            'ou=movable,dc=example,dc=com',
            new Attribute(
                'ou',
                'movable',
            ),
        );
        $this->store(
            'cn=leaf,ou=movable,dc=example,dc=com',
            new Attribute(
                'cn',
                'leaf',
            ),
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
                'ou=movable,o=acme',
                'cn=leaf,ou=movable,o=acme',
            ],
            $this->search(
                'o=acme',
                Filters::or(
                    Filters::present('ou'),
                    Filters::present('cn'),
                ),
            ),
        );
        self::assertSame(
            [],
            $this->search(
                'dc=example,dc=com',
                Filters::equal(
                    'ou',
                    'movable',
                ),
            ),
        );
    }

    public function test_entries_stored_before_their_root_are_found_under_it_after_a_rewrite(): void
    {
        $this->storeNamed(
            'cn=x,ou=mid,o=top',
            'x',
        );
        $this->storeNamed(
            'cn=c,cn=x,ou=mid,o=top',
            'c',
        );
        $this->storeNamed(
            'cn=d,ou=gap,cn=x,ou=mid,o=top',
            'd',
        );
        $this->storeTop();

        $this->storeNamed(
            'cn=x,ou=mid,o=top',
            'x',
            new Attribute(
                'description',
                'changed',
            ),
        );

        $subtree = [
            'cn=x,ou=mid,o=top',
            'cn=c,cn=x,ou=mid,o=top',
            'cn=d,ou=gap,cn=x,ou=mid,o=top',
        ];
        self::assertSame(
            $subtree,
            $this->search(
                'cn=x,ou=mid,o=top',
                Filters::present('uid'),
            ),
        );
        self::assertSame(
            $subtree,
            $this->search(
                'o=top',
                Filters::present('uid'),
            ),
        );
    }

    public function test_a_reindex_keeps_entries_stored_before_their_ancestors_in_their_declared_context(): void
    {
        $this->storeNamed(
            'cn=d,ou=gap,cn=x,ou=mid,o=top',
            'd',
        );
        $this->storeNamed(
            'cn=c,cn=x,ou=mid,o=top',
            'c',
        );
        $this->storeNamed(
            'cn=x,ou=mid,o=top',
            'x',
        );
        $this->storeTop();

        $this->container->get(EntryIndexReindexer::class)->reindex();

        self::assertSame(
            [
                'cn=d,ou=gap,cn=x,ou=mid,o=top',
                'cn=c,cn=x,ou=mid,o=top',
                'cn=x,ou=mid,o=top',
            ],
            $this->search(
                'o=top',
                Filters::present('uid'),
            ),
        );
    }

    public function test_a_write_that_keeps_an_entrys_context_moves_nothing_beneath_it(): void
    {
        $this->storeNamed(
            'cn=x,dc=example,dc=com',
            'x',
        );
        $this->storeNamed(
            'cn=c,cn=x,dc=example,dc=com',
            'c',
        );
        $restamps = count($this->pdo->runsMatching('SET naming_context_id'));

        $this->storeNamed(
            'cn=x,dc=example,dc=com',
            'x',
            new Attribute(
                'description',
                'changed',
            ),
        );

        self::assertCount(
            $restamps,
            $this->pdo->runsMatching('SET naming_context_id'),
        );
    }

    public function test_writes_and_scoped_searches_read_the_naming_context_keys_no_further(): void
    {
        $this->search(
            'dc=example,dc=com',
            Filters::present('cn'),
        );
        $reads = count($this->pdo->runsMatching('FROM naming_contexts'));

        $this->storeNamed(
            'cn=y,dc=example,dc=com',
            'y',
        );
        $this->search(
            'dc=example,dc=com',
            Filters::present('cn'),
        );

        self::assertCount(
            $reads,
            $this->pdo->runsMatching('FROM naming_contexts'),
        );
    }

    public function test_a_subtree_search_seeks_only_its_own_contexts_values(): void
    {
        $this->storeNamed(
            'cn=here,dc=example,dc=com',
            'here',
            new Attribute(
                'sn',
                'shared',
            ),
        );
        $this->storeOther(
            50,
            new Attribute(
                'sn',
                'shared',
            ),
        );

        self::assertSame(
            [
                ['cn=here,dc=example,dc=com'],
                [true],
            ],
            [
                $this->search(
                    'dc=example,dc=com',
                    Filters::equal(
                        'sn',
                        'shared',
                    ),
                ),
                array_values(array_unique(array_map(
                    static fn(string $scan): bool => str_contains(
                        $scan,
                        's.naming_context_id = ?',
                    ),
                    $this->pdo->runsMatching('SELECT DISTINCT s.owner_entry_id'),
                ))),
            ],
        );
    }

    public function test_a_subtree_search_reads_its_few_matches_rather_than_walking_past_a_siblings_many(): void
    {
        $this->storeNamed(
            'cn=here,dc=example,dc=com',
            'here',
        );
        $this->storeOther();

        self::assertSame(
            [
                ['cn=here,dc=example,dc=com'],
                [],
            ],
            [
                $this->search(
                    'dc=example,dc=com',
                    Filters::present('uid'),
                    new ReadBounds(lookthroughLimit: 4),
                ),
                $this->pdo->runsMatching('LIMIT 1 OFFSET ?'),
            ],
        );
    }

    public function test_a_root_based_search_seeks_and_reads_values_in_every_context(): void
    {
        $this->storeNamed(
            'cn=here,dc=example,dc=com',
            'here',
            self::held(),
        );
        $this->storeOther(
            50,
            self::held(),
        );

        $this->search(
            '',
            Filters::present('uid'),
        );
        $this->search(
            '',
            self::heldByName(),
        );

        self::assertSame(
            [
                [],
                [false],
            ],
            [
                $this->pdo->runsMatching('s.naming_context_id'),
                $this->valueSetScoping(),
            ],
        );
    }

    public function test_a_subtree_moved_across_contexts_is_found_by_its_values_under_its_new_context(): void
    {
        $this->storeNamed(
            'ou=movable,dc=example,dc=com',
            'movable',
        );
        $this->storeNamed(
            'cn=leaf,ou=movable,dc=example,dc=com',
            'leaf',
        );
        $this->storeNamed(
            'cn=deep,cn=leaf,ou=movable,dc=example,dc=com',
            'deep',
        );
        $this->storeOther();

        $this->storage->renameSubtree(
            new Dn('ou=movable,dc=example,dc=com'),
            new Dn('ou=movable,o=other'),
        );

        self::assertSame(
            [
                'ou=movable,o=other',
                'cn=leaf,ou=movable,o=other',
                'cn=deep,cn=leaf,ou=movable,o=other',
            ],
            $this->search(
                'ou=movable,o=other',
                Filters::present('uid'),
            ),
        );
        self::assertSame(
            [],
            $this->search(
                'dc=example,dc=com',
                Filters::present('uid'),
            ),
        );
    }

    public function test_a_replica_moving_a_subtree_across_contexts_takes_entries_beneath_an_unstored_one_along(): void
    {
        $this->storeNamed(
            'ou=movable,dc=example,dc=com',
            'movable',
        );
        $this->storeNamed(
            'cn=d,ou=gap,ou=movable,dc=example,dc=com',
            'd',
        );
        $this->storeOther();
        $replica = $this->listContainer(replication: ReplicationConfig::forReplica(
            new ConsumerConfig(new ClientOptions()),
        ));

        $replica->get(EntryWriter::class)->renameSubtree(
            new Dn('ou=movable,dc=example,dc=com'),
            new Dn('ou=movable,o=other'),
        );

        self::assertSame(
            [
                'ou=movable,o=other',
                'cn=d,ou=gap,ou=movable,o=other',
            ],
            $this->search(
                'ou=movable,o=other',
                Filters::present('uid'),
            ),
        );
    }

    public function test_a_composed_search_drives_off_a_part_narrow_only_within_its_context(): void
    {
        $this->storeNamed(
            'cn=here,dc=example,dc=com',
            'here',
            new Attribute(
                'sn',
                'shared',
            ),
        );
        $this->storeOther(
            130,
            new Attribute(
                'sn',
                'shared',
            ),
        );

        self::assertSame(
            ['cn=here,dc=example,dc=com'],
            $this->search(
                'dc=example,dc=com',
                Filters::and(
                    Filters::present('uid'),
                    Filters::equal(
                        'sn',
                        'shared',
                    ),
                ),
            ),
        );
        self::assertNotEmpty($this->pdo->runsMatching('SELECT DISTINCT s.owner_entry_id'));
    }

    public function test_a_composite_search_scopes_its_value_sets_where_its_dialect_reads_them_whole(): void
    {
        $this->storeNamed(
            'cn=here,dc=example,dc=com',
            'here',
            self::held(),
        );
        $this->storeOther(
            50,
            self::held(),
        );

        self::assertSame(
            [
                ['cn=here,dc=example,dc=com'],
                [$this->scopesValueSets()],
            ],
            [
                $this->search(
                    'dc=example,dc=com',
                    self::heldByName(),
                ),
                $this->valueSetScoping(),
            ],
        );
    }

    public function test_a_composite_search_with_a_presence_part_scopes_its_value_sets_where_its_dialect_reads_them_whole(): void
    {
        $this->storeNamed(
            'cn=here,dc=example,dc=com',
            'here',
            self::held(),
        );
        $this->storeOther(
            50,
            new Attribute(
                'description',
                'described',
            ),
        );

        self::assertSame(
            [
                ['cn=here,dc=example,dc=com'],
                [$this->scopesValueSets()],
            ],
            [
                $this->search(
                    'dc=example,dc=com',
                    Filters::or(
                        Filters::equal(
                            'sn',
                            'held',
                        ),
                        Filters::present('description'),
                    ),
                ),
                $this->valueSetScoping(),
            ],
        );
    }

    public function test_a_negated_search_keeps_only_its_own_contexts_entries_lacking_the_value(): void
    {
        $this->storeNamed(
            'cn=here,dc=example,dc=com',
            'here',
            self::held(),
        );
        $this->storeNamed(
            'cn=lacks,dc=example,dc=com',
            'lacks',
        );
        $this->storeOther();

        self::assertSame(
            [
                [
                    'dc=example,dc=com',
                    'cn=lacks,dc=example,dc=com',
                ],
                [$this->scopesValueSets()],
            ],
            [
                $this->search(
                    'dc=example,dc=com',
                    Filters::not(Filters::equal(
                        'sn',
                        'held',
                    )),
                ),
                $this->valueSetScoping(),
            ],
        );
    }

    public function test_a_composite_search_reads_its_few_matches_rather_than_walking_past_a_siblings_many(): void
    {
        $this->storeNamed(
            'cn=here,dc=example,dc=com',
            'here',
            self::held(),
        );
        $this->storeOther(
            50,
            self::held(),
        );

        self::assertSame(
            [
                ['cn=here,dc=example,dc=com'],
                [],
            ],
            [
                $this->search(
                    'dc=example,dc=com',
                    self::heldByName(),
                    new ReadBounds(lookthroughLimit: 4),
                ),
                $this->pdo->runsMatching('LIMIT 1 OFFSET ?'),
            ],
        );
    }

    public function test_a_sorted_search_scopes_its_value_sets_where_its_dialect_reads_them_whole(): void
    {
        $this->storeNamed(
            'cn=here,dc=example,dc=com',
            'here',
            self::held(),
        );
        $this->storeOther(
            50,
            self::held(),
        );

        self::assertSame(
            [
                ['cn=here,dc=example,dc=com'],
                ['cn=here,dc=example,dc=com'],
                [$this->scopesValueSets()],
            ],
            [
                self::dnsOf($this->subject->list(self::sortedByCn(self::heldByName()))),
                self::dnsOf($this->subject->list(self::sortedByCn(Filters::equal(
                    'sn',
                    'held',
                )))),
                $this->valueSetScoping(),
            ],
        );
    }

    public function test_a_count_scopes_its_value_sets_where_its_dialect_reads_them_whole(): void
    {
        $this->storeNamed(
            'cn=here,dc=example,dc=com',
            'here',
            self::held(),
        );
        $this->storeOther(
            50,
            self::held(),
        );

        self::assertSame(
            [
                1,
                1,
                1,
                1,
                [$this->scopesValueSets()],
            ],
            [
                $this->subject->countListed(self::sortedByCn(self::heldByName())),
                $this->subject->countListed(self::sortedByCn(Filters::equal(
                    'sn',
                    'held',
                ))),
                $this->subject->countAhead(
                    self::sortedByCn(self::heldByName()),
                    'z',
                ),
                $this->subject->countAhead(
                    self::sortedByCn(Filters::equal(
                        'sn',
                        'held',
                    )),
                    'z',
                ),
                $this->valueSetScoping(),
            ],
        );
    }

    public function test_a_negated_search_after_a_move_across_contexts_leaves_out_the_moved_holder(): void
    {
        $this->storeNamed(
            'ou=movable,dc=example,dc=com',
            'movable',
            self::held(),
        );
        $this->storeNamed(
            'cn=leaf,ou=movable,dc=example,dc=com',
            'leaf',
            self::held(),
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
                    'cn=keep,ou=movable,o=acme',
                    'o=acme',
                ],
                [$this->scopesValueSets()],
            ],
            [
                $this->search(
                    'o=acme',
                    self::lacksHeld(),
                ),
                $this->valueSetScoping(),
            ],
        );
    }

    public function test_a_negated_search_leaves_out_a_holder_stored_before_its_root(): void
    {
        $this->storeNamed(
            'cn=early,o=acme',
            'early',
            self::held(),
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
                [
                    'cn=plain,o=acme',
                    'o=acme',
                ],
                [$this->scopesValueSets()],
            ],
            [
                $this->search(
                    'o=acme',
                    self::lacksHeld(),
                ),
                $this->valueSetScoping(),
            ],
        );
    }

    public function test_a_negated_search_leaves_out_holders_stored_before_their_root_after_a_rewrite(): void
    {
        $this->storeNamed(
            'cn=x,ou=mid,o=top',
            'x',
            self::held(),
        );
        $this->storeNamed(
            'cn=c,cn=x,ou=mid,o=top',
            'c',
            self::held(),
        );
        $this->storeNamed(
            'cn=d,ou=gap,cn=x,ou=mid,o=top',
            'd',
        );
        $this->storeTop();

        $this->storeNamed(
            'cn=x,ou=mid,o=top',
            'x',
            self::held(),
            new Attribute(
                'description',
                'changed',
            ),
        );

        self::assertSame(
            [
                [
                    'cn=d,ou=gap,cn=x,ou=mid,o=top',
                    'o=top',
                ],
                [$this->scopesValueSets()],
            ],
            [
                $this->search(
                    'o=top',
                    self::lacksHeld(),
                ),
                $this->valueSetScoping(),
            ],
        );
    }

    /**
     * Whether the store's dialect scopes value sets to the naming context.
     */
    abstract private function scopesValueSets(): bool;

    /**
     * The value the value-set tests hold in one context and, in most of them, in its sibling too.
     */
    private static function held(): Attribute
    {
        return new Attribute(
            'sn',
            'held',
        );
    }

    /**
     * A composite of two equality sets, one on the held value and one on a name no entry has.
     */
    private static function heldByName(): FilterInterface
    {
        return Filters::or(
            Filters::equal(
                'cn',
                'held',
            ),
            Filters::equal(
                'sn',
                'held',
            ),
        );
    }

    private static function lacksHeld(): FilterInterface
    {
        return Filters::not(Filters::equal(
            'sn',
            'held',
        ));
    }

    private static function sortedByCn(FilterInterface $filter): StorageListOptions
    {
        return new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn('dc=example,dc=com'),
                subtree: true,
            ),
            filter: $filter,
            sortKeys: [new SortKey('cn')],
        );
    }

    /**
     * Whether each value set the recorded statements read was scoped to a naming context, once per distinct answer.
     *
     * @return list<bool>
     */
    private function valueSetScoping(): array
    {
        $scoping = [];

        foreach ($this->pdo->runsMatching('entry_id IN (SELECT s.owner_entry_id FROM entry_attribute_values s') as $run) {
            preg_match_all(
                '/entry_id IN \(SELECT s\.owner_entry_id FROM entry_attribute_values s\s+WHERE (s\.naming_context_id = \d+ AND )?/',
                $run,
                $sets,
            );
            foreach ($sets[1] as $scope) {
                $scoping[] = $scope !== '';
            }
        }

        return array_values(array_unique($scoping));
    }

    /**
     * A sibling context holding the given number of entries, each with a uid and any other attributes given.
     */
    private function storeOther(
        int $entries = 50,
        Attribute ...$attributes,
    ): void {
        $this->store(
            'o=other',
            new Attribute(
                'o',
                'other',
            ),
        );
        for ($i = 0; $i < $entries; $i++) {
            $this->storeNamed(
                "cn=n$i,o=other",
                "n$i",
                ...$attributes,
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
     * The top of a context reached from its entries only across the never-stored ou=mid.
     */
    private function storeTop(): void
    {
        $this->store(
            'o=top',
            new Attribute(
                'o',
                'top',
            ),
        );
    }

    /**
     * @return list<string>
     */
    private function search(
        string $base,
        FilterInterface $filter,
        ReadBounds $bounds = new ReadBounds(),
    ): array {
        return self::dnsOf($this->subject->list(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn($base),
                subtree: true,
            ),
            filter: $filter,
            bounds: $bounds,
        )));
    }
}

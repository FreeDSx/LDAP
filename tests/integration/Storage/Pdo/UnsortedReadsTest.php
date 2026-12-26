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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Pdo;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedReads;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\EntryLinkFixtureTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\UnsortedReadContractTests;

final class UnsortedReadsTest extends TestCase
{
    use EntryLinkFixtureTrait;
    use UnsortedReadContractTests;

    protected function setUp(): void
    {
        $this->openListStore();
        $this->subject = $this->container->get(UnsortedReads::class);
    }

    public function test_first_child_reads_one_entry_when_several_are_below_the_base(): void
    {
        $this->store('cn=Alice,dc=example,dc=com');
        $this->store('cn=Bob,dc=example,dc=com');
        $this->store('cn=Carol,dc=example,dc=com');

        self::assertSame(
            ['cn=Alice,dc=example,dc=com'],
            $this->listedDNs(StorageListOptions::firstChild(new Dn(self::BASE))),
        );
    }

    public function test_a_long_walk_hands_over_past_a_sparse_stretch_and_walks_again_after_a_full_read(): void
    {
        $numbers = range(
            0,
            4499,
        );
        foreach ($numbers as $i) {
            $attributes = [new Attribute(
                'cn',
                'x',
            )];
            if ($i < 1200 || $i >= 3200) {
                $attributes[] = new Attribute(
                    'description',
                    'x',
                );
            }
            $this->storeUnsorted(
                $i,
                ...$attributes,
            );
        }

        $entryDNs = $this->listedDNs(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::present('description'),
        ));

        self::assertSame(
            [
                [
                    ...self::unsortedRange(
                        0,
                        1199,
                    ),
                    ...self::unsortedRange(
                        3200,
                        4499,
                    ),
                ],
                3,
                1,
            ],
            [
                $entryDNs,
                count($this->pdo->runsMatching('LIMIT 1 OFFSET ?')),
                count($this->pdo->runsMatching('SELECT t.d FROM (')),
            ],
        );
    }

    #[DataProvider('compositeWalks')]
    public function test_a_composite_is_walked_only_when_reading_its_sets_would_pass_the_switch_point(
        FilterInterface $filter,
        bool $walked,
        int $matches,
    ): void {
        $this->storeCompositeFixture();

        $pages = $this->unsortedPages(
            $filter,
            100,
        );

        self::assertSame(
            [
                $walked,
                $matches,
            ],
            [
                $this->walked(),
                count(array_merge(...$pages)),
            ],
        );
    }

    /**
     * Over 400 entries read 100 at a time the switch point is 202, rising with each NOT or OR leaf: 150 is narrow.
     *
     * @return iterable<string, array{FilterInterface, bool, int}>
     */
    public static function compositeWalks(): iterable
    {
        $narrow = Filters::equal(
            'title',
            'n',
        );
        $other = Filters::equal(
            'description',
            'n',
        );
        $rare = Filters::equal(
            'sn',
            'r',
        );
        $placed = Filters::equal(
            'l',
            'n',
        );
        $mail = Filters::present('mail');

        yield 'an AND of broad parts' => [
            Filters::and(
                Filters::equal(
                    'objectClass',
                    'person',
                ),
                $mail,
            ),
            true,
            400,
        ];
        yield 'an AND with a narrow part' => [
            Filters::and(
                $narrow,
                $mail,
            ),
            false,
            150,
        ];
        yield 'an OR of narrow parts summing past it' => [
            Filters::or(
                $narrow,
                $other,
                $placed,
            ),
            true,
            400,
        ];
        yield 'an OR of narrow parts summing past one leaf but short of what testing each arm costs' => [
            Filters::or(
                $narrow,
                $other,
            ),
            false,
            300,
        ];
        yield 'an OR of narrow parts summing short of it' => [
            Filters::or(
                $narrow,
                $rare,
            ),
            false,
            150,
        ];
        yield 'a NOT of a narrow part' => [
            Filters::not($narrow),
            false,
            251,
        ];
        yield 'a NOT of a broad part' => [
            Filters::not($mail),
            true,
            1,
        ];
        yield 'a NOT of an AND reading broad sets' => [
            Filters::not(Filters::and(
                $narrow,
                $mail,
            )),
            true,
            251,
        ];
        yield 'an AND of a set storage cannot count beside a NOT' => [
            Filters::and(
                Filters::present('member'),
                Filters::not($narrow),
            ),
            true,
            0,
        ];
        yield 'an AND of a per-row check beside a NOT' => [
            Filters::and(
                Filters::equal(
                    'hasSubordinates',
                    'FALSE',
                ),
                Filters::not($narrow),
            ),
            false,
            250,
        ];
        yield 'an AND of NOTs negating past it' => [
            Filters::and(
                Filters::not($narrow),
                Filters::not($other),
                Filters::not($placed),
            ),
            true,
            1,
        ];
        yield 'an AND of NOTs negating short of it' => [
            Filters::and(
                Filters::not($narrow),
                Filters::not($rare),
            ),
            false,
            251,
        ];
        yield 'an AND with a broad part beside a NOT' => [
            Filters::and(
                $mail,
                Filters::not($narrow),
            ),
            true,
            250,
        ];
        yield 'an AND with a broad part beside so many NOTs that testing each entry costs more than reading' => [
            Filters::and(
                $mail,
                ...array_map(
                    static fn(int $i): FilterInterface => Filters::not(Filters::equal(
                        'title',
                        'absent-' . $i,
                    )),
                    range(
                        1,
                        8,
                    ),
                ),
            ),
            false,
            400,
        ];
        yield 'an AND of many broad parts, which stops testing an entry at its first false part' => [
            Filters::and(
                Filters::equal(
                    'objectClass',
                    'person',
                ),
                $mail,
                Filters::equal(
                    'st',
                    'x',
                ),
                Filters::equal(
                    'street',
                    'x',
                ),
            ),
            true,
            400,
        ];
        yield 'an OR with a broad part beside so many arms that testing each entry costs more than reading' => [
            Filters::or(
                $mail,
                ...array_map(
                    static fn(int $i): FilterInterface => Filters::gte(
                        'title',
                        'zz' . $i,
                    ),
                    range(
                        1,
                        8,
                    ),
                ),
            ),
            false,
            400,
        ];
        yield 'an AND over an OR holding a NOT' => [
            Filters::and(
                $mail,
                Filters::or(
                    Filters::not($narrow),
                    $rare,
                ),
            ),
            true,
            260,
        ];
        yield 'an AND with a part matching nothing' => [
            Filters::and(
                $mail,
                Filters::equal(
                    'bogusAttr',
                    'x',
                ),
            ),
            false,
            0,
        ];
        yield 'an AND with a narrow part and one storage cannot count' => [
            Filters::and(
                $narrow,
                Filters::equal(
                    'hasSubordinates',
                    'FALSE',
                ),
            ),
            false,
            150,
        ];
        yield 'an AND with a part storage cannot count' => [
            Filters::and(
                $mail,
                Filters::equal(
                    'hasSubordinates',
                    'FALSE',
                ),
            ),
            true,
            400,
        ];
        yield 'an OR with a part storage cannot count' => [
            Filters::or(
                $rare,
                Filters::equal(
                    'hasSubordinates',
                    'TRUE',
                ),
            ),
            true,
            11,
        ];
        yield 'a lone part storage cannot count' => [
            Filters::equal(
                'hasSubordinates',
                'FALSE',
            ),
            false,
            400,
        ];
        yield 'an OR of linked lookups' => [
            Filters::or(
                Filters::equal(
                    'member',
                    'cn=e00001,dc=example,dc=com',
                ),
                Filters::equal(
                    'member',
                    'cn=e00002,dc=example,dc=com',
                ),
            ),
            false,
            1,
        ];
    }

    public function test_a_walk_steps_by_the_switch_point_however_many_parts_its_check_tests(): void
    {
        $this->storeCompositeFixture();

        $this->unsortedPages(
            Filters::and(
                Filters::present('mail'),
                Filters::not(Filters::equal(
                    'title',
                    'n',
                )),
            ),
            100,
        );

        $boundaries = $this->pdo->bindingsMatching('LIMIT 1 OFFSET ?');

        self::assertSame(
            201,
            $boundaries[0][1][0],
        );
    }

    public function test_lists_differing_only_in_size_limit_share_one_prepared_statement(): void
    {
        foreach ([1, 2, 3] as $i) {
            $this->store(
                "cn=e{$i},dc=example,dc=com",
                new Attribute(
                    'sn',
                    'x',
                ),
            );
        }

        foreach ([1, 2, 3] as $lookthroughLimit) {
            $this->listedDNs(new StorageListOptions(
                scope: $this->subtreeScope(),
                filter: Filters::equal(
                    'sn',
                    'x',
                ),
                bounds: new ReadBounds(lookthroughLimit: $lookthroughLimit),
            ));
        }

        self::assertCount(
            1,
            array_filter(
                $this->pdo->preparedMatching('LIMIT ?'),
                static fn(string $query): bool => !str_contains(
                    $query,
                    'entry_attribute_links',
                ),
            ),
        );
    }

    public function test_listing_from_the_root_returns_every_entry(): void
    {
        $this->store('cn=Alice,dc=example,dc=com');

        self::assertCount(
            2,
            $this->listedDNs(StorageListOptions::matchAll(
                new Dn(''),
                true,
            )),
        );
    }

    public function test_interleaved_lists_do_not_share_cursor_state(): void
    {
        $this->store('cn=Alice,dc=example,dc=com');
        $this->store('cn=Bob,dc=example,dc=com');
        $this->store('cn=Carol,dc=example,dc=com');
        $options = StorageListOptions::matchAll(
            new Dn(self::BASE),
            true,
        );

        $outer = $this->subject->stream($options)->entries();
        $outer->current();
        $outer->next();

        $inner = iterator_to_array($this->subject->stream($options)->entries());

        $remaining = [];
        while ($outer->valid()) {
            $remaining[] = $outer->current();
            $outer->next();
        }

        self::assertCount(
            4,
            $inner,
        );
        self::assertCount(
            3,
            $remaining,
        );
    }

    /**
     * @return list<string>
     */
    private function listedDNs(StorageListOptions $options): array
    {
        return self::entryDNs($this->subject->stream($options));
    }

    /**
     * People with mail, st and street: 150 titled, 150 described, the last 150 placed, ten surnamed, the first a group.
     */
    private function storeCompositeFixture(): void
    {
        $numbers = range(
            0,
            399,
        );
        foreach ($numbers as $i) {
            $attributes = [
                new Attribute(
                    'objectClass',
                    'person',
                ),
                new Attribute(
                    'mail',
                    'x',
                ),
                new Attribute(
                    'st',
                    'x',
                ),
                new Attribute(
                    'street',
                    'x',
                ),
            ];
            if ($i < 150) {
                $attributes[] = new Attribute(
                    'title',
                    'n',
                );
            }
            if ($i >= 150 && $i < 300) {
                $attributes[] = new Attribute(
                    'description',
                    'n',
                );
            }
            if ($i >= 250) {
                $attributes[] = new Attribute(
                    'l',
                    'n',
                );
            }
            if ($i < 10) {
                $attributes[] = new Attribute(
                    'sn',
                    'r',
                );
            }
            $this->storeUnsorted(
                $i,
                ...$attributes,
            );
        }

        foreach ([1, 2] as $member) {
            $this->linkTogether(
                $this->pdo,
                self::unsortedDn(0),
                self::unsortedDn($member),
            );
        }
    }
}

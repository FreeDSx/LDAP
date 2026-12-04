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
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedReads;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\UnsortedReadContractTests;

final class UnsortedReadsTest extends TestCase
{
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
            $this->dns(StorageListOptions::firstChild(new Dn(self::BASE))),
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

        $dns = $this->dns(new StorageListOptions(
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
                $dns,
                count($this->pdo->runsMatching('LIMIT 1 OFFSET ?')),
                count($this->pdo->runsMatching('SELECT t.d FROM (')),
            ],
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
            $this->dns(new StorageListOptions(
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
            $this->dns(StorageListOptions::matchAll(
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
    private function dns(StorageListOptions $options): array
    {
        return self::dnsOf($this->subject->stream($options));
    }
}

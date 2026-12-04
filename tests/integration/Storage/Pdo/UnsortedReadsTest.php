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
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;

final class UnsortedReadsTest extends TestCase
{
    use PdoListFixtureTrait;

    private UnsortedReads $subject;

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

    public function test_a_composed_filter_search_from_the_root_skips_an_excluded_reserved_context(): void
    {
        $this->storeTop(
            'cn=config',
            'config',
        );
        $this->storeTop(
            'cn=server,cn=config',
            'server',
        );
        $this->storeTop(
            'cn=server,dc=example,dc=com',
            'server',
        );

        $dns = $this->dns(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(''),
                subtree: true,
                excludedSuffixes: [new Dn('cn=config')],
            ),
            filter: Filters::and(
                Filters::equal(
                    'objectClass',
                    'top',
                ),
                Filters::equal(
                    'cn',
                    'server',
                ),
            ),
        ));

        self::assertContains(
            'cn=server,dc=example,dc=com',
            $dns,
        );
        self::assertNotContains(
            'cn=server,cn=config',
            $dns,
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

    private function storeTop(
        string $dn,
        string $cn,
    ): void {
        $this->store(
            $dn,
            new Attribute(
                'cn',
                $cn,
            ),
            new Attribute(
                'objectClass',
                'top',
            ),
        );
    }
}

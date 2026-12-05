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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;

final class NamingContextScopingTest extends TestCase
{
    use PdoListFixtureTrait;

    private EntryLister $subject;

    protected function setUp(): void
    {
        $this->openListStore();
        $this->subject = $this->container->get(EntryLister::class);
    }

    public function test_a_subtree_search_prunes_to_its_own_naming_context(): void
    {
        $this->store(
            'cn=here,dc=example,dc=com',
            new Attribute('cn', 'here'),
        );
        $this->store(
            'o=other',
            new Attribute('o', 'other'),
        );
        $this->store(
            'cn=there,o=other',
            new Attribute('cn', 'there'),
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
            new Attribute('cn', 'match'),
        );
        $this->store(
            'o=other',
            new Attribute('o', 'other'),
        );
        for ($i = 0; $i < 50; $i++) {
            $this->store(
                "cn=n$i,o=other",
                new Attribute('cn', 'match'),
            );
        }

        self::assertSame(
            ['cn=here,dc=example,dc=com'],
            $this->search(
                'dc=example,dc=com',
                Filters::equal('cn', 'match'),
            ),
        );
    }

    public function test_a_root_based_search_spans_every_naming_context(): void
    {
        $this->store(
            'cn=here,dc=example,dc=com',
            new Attribute('cn', 'both'),
        );
        $this->store(
            'o=other',
            new Attribute('o', 'other'),
        );
        $this->store(
            'cn=there,o=other',
            new Attribute('cn', 'both'),
        );

        self::assertSame(
            [
                'cn=here,dc=example,dc=com',
                'cn=there,o=other',
            ],
            $this->search(
                '',
                Filters::equal('cn', 'both'),
            ),
        );
    }

    public function test_an_entry_stored_before_its_root_is_found_once_the_root_adopts_it(): void
    {
        $this->store(
            'cn=early,o=acme',
            new Attribute('cn', 'early'),
        );
        $this->store(
            'o=acme',
            new Attribute('o', 'acme'),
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
            new Attribute('ou', 'movable'),
        );
        $this->store(
            'cn=leaf,ou=movable,dc=example,dc=com',
            new Attribute('cn', 'leaf'),
        );
        $this->store(
            'o=acme',
            new Attribute('o', 'acme'),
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
                Filters::equal('ou', 'movable'),
            ),
        );
    }

    /**
     * @return list<string>
     */
    private function search(
        string $base,
        FilterInterface $filter,
    ): array {
        return self::dnsOf($this->subject->list(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn($base),
                subtree: true,
            ),
            filter: $filter,
        )));
    }
}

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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLookupQueries;
use PHPUnit\Framework\TestCase;

final class EntryLookupQueriesTest extends TestCase
{
    private EntryLookupQueries $subject;

    protected function setUp(): void
    {
        $this->subject = new EntryLookupQueries(new SqliteDialect());
    }

    public function test_child_DNs_are_selected_by_parent_dn(): void
    {
        $parents = ['ou=people,dc=example', 'ou=groups,dc=example'];
        $query = $this->subject->childDNs($parents);

        self::assertStringEndsWith(
            'WHERE lc_parent_dn IN (?, ?)',
            $query->sql,
        );
        self::assertSame(
            $parents,
            $query->params,
        );
    }

    public function test_entries_are_selected_by_their_own_DNs(): void
    {
        $entryDNs = ['cn=alice,dc=example', 'cn=bob,dc=example'];
        $query = $this->subject->entriesAt($entryDNs);

        self::assertStringEndsWith(
            'WHERE lc_dn IN (?, ?)',
            $query->sql,
        );
        self::assertSame(
            $entryDNs,
            $query->params,
        );
    }
}

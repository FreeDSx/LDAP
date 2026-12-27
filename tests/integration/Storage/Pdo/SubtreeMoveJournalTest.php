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

use PDOException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Storage\SubtreeMoveJournalContractTests;

final class SubtreeMoveJournalTest extends TestCase
{
    use SubtreeMoveJournalContractTests;

    private ThrowawaySqliteDatabase $database;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        $this->openDirectory($this->database->config());
    }

    protected function tearDown(): void
    {
        // Windows cannot delete a database that a connection still holds open.
        unset($this->container);
        $this->database->drop();
    }

    public function test_a_rename_refused_by_the_journal_part_way_leaves_no_trace(): void
    {
        $last = self::PEOPLE;
        $this->database->connect()->exec(<<<SQL
            CREATE TRIGGER refuse_last BEFORE INSERT ON ldap_change_journal
            WHEN NEW.dn = 'cn=person$last,ou=staff,dc=foo,dc=bar'
            BEGIN SELECT RAISE(ABORT, 'refused'); END
            SQL);

        try {
            $this->renamePeopleToStaff();
            self::fail('The rename should not outlive the journal refusing its last record.');
        } catch (PDOException) {
        }

        self::assertSame(
            [],
            $this->journaled(),
        );
        self::assertSame(
            [],
            $this->sink->written,
        );
        self::assertTrue($this->holds("cn=person$last,ou=people,dc=foo,dc=bar"));
        self::assertFalse($this->holds('ou=staff,dc=foo,dc=bar'));
    }
}

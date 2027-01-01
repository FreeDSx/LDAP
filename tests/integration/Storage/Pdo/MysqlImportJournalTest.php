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

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\MysqlDatabaseTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class MysqlImportJournalTest extends TestCase
{
    use MysqlDatabaseTrait;

    private const STAFF = 'ou=staff,dc=example,dc=com';

    private const ELSEWHERE = 'cn=elsewhere,dc=example,dc=com';

    /**
     * With only a few rows, MariaDB reads a table whole and waits for the rows of the import.
     */
    private const IMPORTED = 50;

    private ChangeJournalInterface $journal;

    protected function setUp(): void
    {
        $this->server()->seedEntries([
            Entry::fromArray(
                'dc=example,dc=com',
                ['dc' => ['example']],
            ),
            Entry::fromArray(
                self::STAFF,
                ['ou' => ['staff']],
            ),
            $this->person(self::ELSEWHERE),
        ]);
        $this->journal = Container::forServer($this->options())->get(ChangeJournalInterface::class);
    }

    public function test_an_unrelated_entry_can_be_changed_while_an_import_is_open(): void
    {
        $before = $this->journal->latestSeq();

        $this->server()->seedEntries($this->importAroundAnotherChange());

        $journaled = [];
        foreach ($this->journal->read($before) as $record) {
            $journaled[$record->seq - $before] = $record->change->dn->toString();
        }
        self::assertSame(
            array_combine(
                range(
                    1,
                    self::IMPORTED + 1,
                ),
                [self::ELSEWHERE, ...$this->importedDNs()],
            ),
            $journaled,
        );
    }

    /**
     * @return Generator<Entry>
     */
    private function importAroundAnotherChange(): Generator
    {
        foreach ($this->importedDNs() as $dn) {
            yield $this->person($dn);
        }

        $this->server()->applyChanges(new StringLdifLoader(
            'dn: ' . self::ELSEWHERE . <<<LDIF

                changetype: modify
                replace: sn
                sn: changed
                -
                LDIF,
        ));
    }

    /**
     * @return list<string>
     */
    private function importedDNs(): array
    {
        return array_map(
            static fn(int $number): string => "cn={$number}," . self::STAFF,
            range(
                1,
                self::IMPORTED,
            ),
        );
    }

    private function person(string $dn): Entry
    {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => ['person'],
                'cn' => [(new Dn($dn))->getRdn()->getValue()],
                'sn' => ['person'],
            ],
        );
    }

    private function server(): LdapServer
    {
        return new LdapServer($this->options());
    }

    private function options(): ServerOptions
    {
        return TestServerOptions::forStorage($this->database->config())
            ->setChangeJournalConfig(new ChangeJournalConfig());
    }
}

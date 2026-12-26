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

namespace Tests\Integration\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutsideNamingContextException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnusableSubstringIndexException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use FreeDSx\Ldap\ServerOptions;
use PDO;
use PDOException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_map;
use function array_values;
use function implode;
use function in_array;
use function is_string;
use function iterator_to_array;
use function sort;
use function strtolower;

abstract class SubstringIndexChangeTestCase extends TestCase
{
    private const SEED = <<<LDIF
        dn: dc=example,dc=com
        objectClass: domain
        dc: example

        dn: cn=keep,dc=example,dc=com
        objectClass: person
        cn: keep
        sn: Keepsmith

        dn: cn=gone1,dc=example,dc=com
        objectClass: person
        cn: gone1
        sn: Goldsmith

        dn: cn=gone2,dc=example,dc=com
        objectClass: person
        cn: gone2
        sn: Goldsmith

        dn: cn=gone3,dc=example,dc=com
        objectClass: person
        cn: gone3
        sn: Goldsmith

        dn: cn=changed1,dc=example,dc=com
        objectClass: person
        cn: changed1
        sn: Tinsmith

        dn: cn=changed2,dc=example,dc=com
        objectClass: person
        cn: changed2
        sn: Tinsmith

        dn: cn=changed3,dc=example,dc=com
        objectClass: person
        cn: changed3
        sn: Tinsmith

        LDIF;

    private const INDEX_TABLES = [
        'trigram' => 'entry_attribute_trigrams',
        'fts5' => 'entry_attribute_fts',
    ];

    /**
     * @return iterable<string, array{SubstringIndexMode, list<SubstringIndexMode>}>
     */
    abstract public static function switchProvider(): iterable;

    /**
     * @param list<SubstringIndexMode> $switches
     */
    #[DataProvider('switchProvider')]
    public function test_a_reindex_switches_the_substring_index_and_writes_and_searches_stay_correct(
        SubstringIndexMode $initial,
        array $switches,
    ): void {
        $this->skipWithoutFts5([$initial, ...$switches]);
        $this->server($initial)->seed(new StringLdifLoader(self::SEED));

        foreach ($switches as $index => $mode) {
            $leg = $index + 1;
            $this->server($mode)->reindex();
            $this->server($mode)->applyChanges(new StringLdifLoader($this->changes($leg)));

            self::assertSame(
                $this->expectedAfter($leg),
                $this->smiths($mode),
            );
            self::assertSame(
                $this->nameOf($mode),
                $this->recorded(),
            );
            self::assertSame(
                $this->tablesOf($mode),
                $this->indexTables(),
            );
        }
    }

    public function test_a_switch_to_fts5_indexes_exactly_the_values_in_scope(): void
    {
        $this->skipWithoutFts5([SubstringIndexMode::Fts5]);
        $this->server(SubstringIndexMode::Trigram)->seed(new StringLdifLoader(self::SEED));

        $this->server(SubstringIndexMode::Fts5)->reindex();
        $this->server(SubstringIndexMode::Fts5)->applyChanges(new StringLdifLoader($this->changes(1)));

        self::assertSame(
            $this->indexedValueIds(),
            $this->ftsRowIds(),
        );
    }

    public function test_a_start_with_another_substring_index_than_the_recorded_one_is_refused(): void
    {
        $this->server(SubstringIndexMode::Trigram)->seed(new StringLdifLoader(self::SEED));

        try {
            $this->server(SubstringIndexMode::None)->applyChanges(new StringLdifLoader($this->changes(1)));
            self::fail('Expected the start to be refused.');
        } catch (UnusableSubstringIndexException $e) {
            self::assertStringContainsString(
                'reindex()',
                $e->getMessage(),
            );
        }

        self::assertSame(
            'trigram',
            $this->recorded(),
        );
        self::assertSame(
            ['entry_attribute_trigrams'],
            $this->indexTables(),
        );
    }

    public function test_auto_keeps_the_substring_index_the_database_records(): void
    {
        $this->server(SubstringIndexMode::None)->seed(new StringLdifLoader(self::SEED));

        $this->server(SubstringIndexMode::Auto)->applyChanges(new StringLdifLoader($this->changes(1)));

        self::assertSame(
            'none',
            $this->recorded(),
        );
        self::assertSame(
            [],
            $this->indexTables(),
        );
        self::assertSame(
            $this->expectedAfter(1),
            $this->smiths(SubstringIndexMode::Auto),
        );
    }

    public function test_a_database_holding_entries_without_a_recorded_index_is_refused_until_a_reindex_records_it(): void
    {
        $this->server(SubstringIndexMode::Trigram)->seed(new StringLdifLoader(self::SEED));
        $this->connection()->exec('DELETE FROM ldap_storage_settings');

        try {
            $this->server(SubstringIndexMode::Trigram)->applyChanges(new StringLdifLoader($this->changes(1)));
            self::fail('Expected the start to be refused.');
        } catch (UnusableSubstringIndexException) {
        }
        $this->server(SubstringIndexMode::Trigram)->reindex();
        $this->server(SubstringIndexMode::Trigram)->applyChanges(new StringLdifLoader($this->changes(1)));

        self::assertSame(
            'trigram',
            $this->recorded(),
        );
        self::assertSame(
            $this->expectedAfter(1),
            $this->smiths(SubstringIndexMode::Trigram),
        );
    }

    public function test_a_recorded_index_this_server_cannot_maintain_is_refused_until_a_reindex_switches_it(): void
    {
        $this->server(SubstringIndexMode::None)->seed(new StringLdifLoader(self::SEED));
        $this->connection()->exec("UPDATE ldap_storage_settings SET value = 'retired'");

        try {
            $this->server(SubstringIndexMode::Auto)->applyChanges(new StringLdifLoader($this->changes(1)));
            self::fail('Expected the start to be refused.');
        } catch (UnusableSubstringIndexException $e) {
            self::assertStringContainsString(
                '"retired"',
                $e->getMessage(),
            );
        }
        $this->server(SubstringIndexMode::Trigram)->reindex();

        self::assertSame(
            'trigram',
            $this->recorded(),
        );
        self::assertSame(
            $this->expectedAfter(0),
            $this->smiths(SubstringIndexMode::Trigram),
        );
    }

    public function test_a_failed_switch_leaves_the_recorded_index_serving(): void
    {
        $this->server(SubstringIndexMode::Trigram)->seed(new StringLdifLoader(self::SEED));

        try {
            $this->server(
                SubstringIndexMode::None,
                'dc=other,dc=com',
            )->reindex();
            self::fail('Expected the reindex to fail.');
        } catch (OutsideNamingContextException) {
        }
        $this->server(SubstringIndexMode::Trigram)->applyChanges(new StringLdifLoader($this->changes(1)));

        self::assertSame(
            'trigram',
            $this->recorded(),
        );
        self::assertSame(
            ['entry_attribute_trigrams'],
            $this->indexTables(),
        );
        self::assertSame(
            $this->expectedAfter(1),
            $this->smiths(SubstringIndexMode::Trigram),
        );
    }

    /**
     * A new configuration for the database under test, each call its own.
     */
    abstract protected function storage(): PdoConfig;

    abstract protected function connection(): PDO;

    /**
     * @param list<SubstringIndexMode> $modes
     */
    private function skipWithoutFts5(array $modes): void
    {
        if (!in_array(SubstringIndexMode::Fts5, $modes, true)) {
            return;
        }

        if ($this->storage()->getDriver() !== PdoDriver::Sqlite) {
            self::markTestSkipped('The FTS5 substring index is only available on SQLite.');
        }

        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }
    }

    /**
     * An add, then a delete and a modify of entries the index held before the switch.
     */
    private function changes(int $leg): string
    {
        return implode(
            "\n",
            [
                "dn: cn=new$leg,dc=example,dc=com",
                'changetype: add',
                'objectClass: person',
                "cn: new$leg",
                'sn: Newsmith',
                '',
                "dn: cn=gone$leg,dc=example,dc=com",
                'changetype: delete',
                '',
                "dn: cn=changed$leg,dc=example,dc=com",
                'changetype: modify',
                'replace: sn',
                'sn: Whitesmith',
                '-',
                '',
            ],
        );
    }

    /**
     * @return list<string>
     */
    private function expectedAfter(int $legs): array
    {
        $entryDNs = [
            'cn=changed1,dc=example,dc=com',
            'cn=changed2,dc=example,dc=com',
            'cn=changed3,dc=example,dc=com',
            'cn=keep,dc=example,dc=com',
        ];
        for ($leg = 1; $leg <= 3; $leg++) {
            $entryDNs[] = $leg <= $legs
                ? "cn=new$leg,dc=example,dc=com"
                : "cn=gone$leg,dc=example,dc=com";
        }
        sort($entryDNs);

        return $entryDNs;
    }

    /**
     * @return list<string>
     */
    private function smiths(SubstringIndexMode $mode): array
    {
        $entries = Container::forServer($this->options($mode))
            ->get(ListEntryInterface::class)
            ->list(new StorageListOptions(
                new ListScope(
                    new Dn('dc=example,dc=com'),
                    subtree: true,
                ),
                Filters::contains(
                    'sn',
                    'smith',
                ),
            ))
            ->entries();

        $entryDNs = array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            iterator_to_array(
                $entries,
                false,
            ),
        );
        sort($entryDNs);

        return $entryDNs;
    }

    private function recorded(): ?string
    {
        $statement = $this->connection()->query("SELECT value FROM ldap_storage_settings WHERE name = 'substring_index'");
        self::assertNotFalse($statement);
        $value = $statement->fetchColumn();

        return is_string($value) ? $value : null;
    }

    private function nameOf(SubstringIndexMode $mode): string
    {
        return match ($mode) {
            SubstringIndexMode::Fts5 => 'fts5',
            SubstringIndexMode::Trigram => 'trigram',
            SubstringIndexMode::None => 'none',
            SubstringIndexMode::Auto => self::fail('A switch names the index it moves to.'),
        };
    }

    /**
     * @return list<string>
     */
    private function tablesOf(SubstringIndexMode $mode): array
    {
        $name = $this->nameOf($mode);

        return isset(self::INDEX_TABLES[$name])
            ? [self::INDEX_TABLES[$name]]
            : [];
    }

    /**
     * @return list<string>
     */
    private function indexTables(): array
    {
        $present = [];
        foreach (self::INDEX_TABLES as $table) {
            if ($this->hasTable($table)) {
                $present[] = $table;
            }
        }

        return $present;
    }

    private function hasTable(string $table): bool
    {
        try {
            $this->connection()->query("SELECT COUNT(*) FROM $table");
        } catch (PDOException) {
            return false;
        }

        return true;
    }

    /**
     * @return list<mixed>
     */
    private function indexedValueIds(): array
    {
        $indexed = implode(
            ', ',
            array_map(
                static fn(string $attribute): string => "'" . strtolower($attribute) . "'",
                Fts5SubstringIndex::DEFAULT_ATTRIBUTES,
            ),
        );

        return $this->column(
            "SELECT value_id FROM entry_attribute_values WHERE attr_name_lower IN ($indexed) ORDER BY value_id",
        );
    }

    /**
     * Runs the index's own integrity check first, which throws on an index that no longer matches what it holds.
     *
     * @return list<mixed>
     */
    private function ftsRowIds(): array
    {
        $this->connection()->exec("INSERT INTO entry_attribute_fts(entry_attribute_fts) VALUES ('integrity-check')");

        return $this->column('SELECT rowid FROM entry_attribute_fts ORDER BY rowid');
    }

    /**
     * @return list<mixed>
     */
    private function column(string $sql): array
    {
        $statement = $this->connection()->query($sql);
        self::assertNotFalse($statement);

        return array_values($statement->fetchAll(PDO::FETCH_COLUMN));
    }

    private function server(
        SubstringIndexMode $mode,
        string $namingContext = 'dc=example,dc=com',
    ): LdapServer {
        return new LdapServer($this->options(
            $mode,
            $namingContext,
        ));
    }

    private function options(
        SubstringIndexMode $mode,
        string $namingContext = 'dc=example,dc=com',
    ): ServerOptions {
        return new ServerOptions(new DatabaseConfig(
            $this->storage()->setSubstringIndexMode($mode),
            [$namingContext],
        ));
    }
}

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
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutsideNamingContextException;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\ServerOptions;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_filter;
use function array_map;
use function array_unique;
use function array_values;
use function count;
use function is_numeric;
use function is_string;

final class NamingContextKeysTest extends TestCase
{
    private const EXAMPLE = 'dc=example,dc=com';

    private const OTHER = 'o=other';

    private PDO $pdo;

    protected function setUp(): void
    {
        $this->pdo = new PDO('sqlite::memory:');
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply($this->pdo);
    }

    public function test_an_entry_takes_the_key_of_the_declared_context_its_dn_falls_in(): void
    {
        $keys = $this->keyed([self::EXAMPLE])->get(NamingContextKeys::class);

        self::assertSame(
            $keys->keyOf(new Dn(self::EXAMPLE)),
            $keys->keyOf(new Dn('cn=alice,ou=people,dc=example,dc=com')),
        );
    }

    public function test_each_declared_context_has_its_own_key(): void
    {
        $keys = $this->keyed([
            self::EXAMPLE,
            self::OTHER,
        ])->get(NamingContextKeys::class);

        self::assertNotSame(
            $keys->keyOf(new Dn(self::EXAMPLE)),
            $keys->keyOf(new Dn(self::OTHER)),
        );
    }

    public function test_a_dn_outside_every_declared_context_has_no_key(): void
    {
        $keys = $this->keyed([self::EXAMPLE])->get(NamingContextKeys::class);

        $this->expectException(OutsideNamingContextException::class);
        $this->expectExceptionMessage('The entry "cn=x,dc=elsewhere" lies outside every declared naming context.');

        $keys->keyOf(new Dn('cn=x,dc=elsewhere'));
    }

    public function test_a_declared_context_not_keyed_yet_has_no_key(): void
    {
        $keys = $this->container([self::EXAMPLE])->get(NamingContextKeys::class);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The naming context "dc=example,dc=com" has no storage key.');

        $keys->keyOf(new Dn(self::EXAMPLE));
    }

    public function test_a_search_base_outside_every_keyed_context_is_left_unscoped(): void
    {
        $keys = $this->container([self::EXAMPLE])->get(NamingContextKeys::class);

        self::assertSame(
            [
                null,
                null,
            ],
            [
                $keys->scopeOf(new Dn('dc=elsewhere')),
                $keys->scopeOf(new Dn(self::EXAMPLE)),
            ],
        );
    }

    public function test_only_a_search_base_written_as_its_contexts_root_reads_the_whole_context(): void
    {
        $keys = $this->keyed([self::EXAMPLE])->get(NamingContextKeys::class);
        $key = $keys->keyOf(new Dn(self::EXAMPLE));

        self::assertEquals(
            [
                new NamingContextScope(
                    $key,
                    true,
                ),
                new NamingContextScope(
                    $key,
                    true,
                ),
                new NamingContextScope(
                    $key,
                    false,
                ),
                new NamingContextScope(
                    $key,
                    false,
                ),
            ],
            [
                $keys->scopeOf(new Dn(self::EXAMPLE)),
                $keys->scopeOf(new Dn('DC=Example,DC=Com')),
                $keys->scopeOf(new Dn('domainComponent=example,dc=com')),
                $keys->scopeOf(new Dn('ou=people,' . self::EXAMPLE)),
            ],
        );
    }

    public function test_a_dn_spelled_with_an_attribute_alias_takes_its_contexts_key(): void
    {
        $keys = $this->keyed([self::EXAMPLE])->get(NamingContextKeys::class);

        self::assertSame(
            $keys->keyOf(new Dn(self::EXAMPLE)),
            $keys->keyOf(new Dn('commonName=x,domainComponent=example,dc=com')),
        );
    }

    public function test_a_context_keyed_after_the_keys_were_read_is_found(): void
    {
        $keys = $this->container([self::EXAMPLE])->get(NamingContextKeys::class);
        self::assertNull($keys->scopeOf(new Dn(self::EXAMPLE)));

        $this->keyed([self::EXAMPLE]);

        self::assertNotNull($keys->scopeOf(new Dn(self::EXAMPLE)));
    }

    public function test_minting_keys_every_declared_context_and_the_servers_own(): void
    {
        $this->keyed([self::EXAMPLE]);

        self::assertSame(
            [
                ConfigDn::Root->value,
                ConfigDn::Shared->value,
                'dc=example,dc=com',
            ],
            $this->recordedSuffixes(),
        );
    }

    public function test_minting_again_records_nothing_new(): void
    {
        $container = $this->keyed([self::EXAMPLE]);
        $before = $container->get(NamingContextKeys::class)->keyOf(new Dn(self::EXAMPLE));

        $container->get(NamingContextKeyStoreInterface::class)->mint();

        self::assertSame(
            [
                $before,
                3,
            ],
            [
                $container->get(NamingContextKeys::class)->keyOf(new Dn(self::EXAMPLE)),
                count($this->recordedSuffixes()),
            ],
        );
    }

    public function test_minting_again_waits_for_no_write_of_another_connection(): void
    {
        $this->expectNotToPerformAssertions();

        $database = ThrowawaySqliteDatabase::create();
        $container = Container::forServer(new ServerOptions(new DatabaseConfig(
            $database->config()->setSqliteBusyTimeout(0),
            [self::EXAMPLE],
        )));
        $keys = $container->get(NamingContextKeyStoreInterface::class);
        $keys->mint();
        $writer = $database->connect();
        $writer->exec('BEGIN IMMEDIATE');

        try {
            $keys->mint();
        } finally {
            unset(
                $keys,
                $container,
                $writer,
            );
            $database->drop();
        }
    }

    public function test_entries_under_a_context_no_longer_declared_are_refused_by_name(): void
    {
        $this->storeUnder(
            [
                self::EXAMPLE,
                self::OTHER,
            ],
            'cn=x,o=other',
        );
        $narrowed = $this->keyed([self::EXAMPLE])->get(NamingContextKeyStoreInterface::class);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(
            'Entries are stored under the naming context "o=other" that is no longer declared.',
        );

        $narrowed->assertOnlyDeclaredInUse();
    }

    public function test_an_undeclared_context_nothing_is_stored_under_is_accepted(): void
    {
        $this->expectNotToPerformAssertions();

        $this->storeUnder(
            [
                self::EXAMPLE,
                self::OTHER,
            ],
            'cn=x,dc=example,dc=com',
        );

        $this->keyed([self::EXAMPLE])
            ->get(NamingContextKeyStoreInterface::class)
            ->assertOnlyDeclaredInUse();
    }

    public function test_dropping_unused_keys_keeps_declared_ones_and_those_still_in_use(): void
    {
        $this->storeUnder(
            [
                self::EXAMPLE,
                self::OTHER,
                'o=unused',
            ],
            'cn=x,o=other',
        );

        $this->keyed([self::EXAMPLE])
            ->get(NamingContextKeyStoreInterface::class)
            ->dropUnused();

        self::assertSame(
            [
                ConfigDn::Root->value,
                ConfigDn::Shared->value,
                'dc=example,dc=com',
                'o=other',
            ],
            $this->recordedSuffixes(),
        );
    }

    public function test_keys_read_in_a_transaction_that_rolled_back_are_minted_again(): void
    {
        $container = $this->container([
            self::EXAMPLE,
            self::OTHER,
        ]);
        try {
            $container->get(PdoConnection::class)->atomic(static function () use ($container): void {
                $container->get(NamingContextKeyStoreInterface::class)->mint();
                $container->get(NamingContextKeys::class)->keyOf(new Dn(self::OTHER));

                throw new RuntimeException('Rolled back.');
            });
        } catch (RuntimeException) {
        }

        $container->get(NamingContextKeyStoreInterface::class)->mint();

        self::assertSame(
            [
                ConfigDn::Root->value,
                ConfigDn::Shared->value,
                'dc=example,dc=com',
                'o=other',
            ],
            $this->recordedSuffixes(),
        );
    }

    public function test_an_entry_takes_the_context_key_of_its_dn_whatever_its_stored_parent_carries(): void
    {
        $this->storeUnder(
            [self::EXAMPLE],
            self::EXAMPLE,
        );
        $widened = $this->keyed(['dc=com']);

        $widened->get(WriteEntryInterface::class)->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=x,dc=example,dc=com'),
            new Attribute(
                'cn',
                'x',
            ),
        )));

        self::assertSame(
            $widened->get(NamingContextKeys::class)->keyOf(new Dn('dc=com')),
            $this->storedKeyOf('cn=x,dc=example,dc=com'),
        );
    }

    public function test_an_entry_stored_before_its_root_takes_the_roots_key(): void
    {
        $container = $this->keyed([self::EXAMPLE]);
        $writer = $container->get(WriteEntryInterface::class);
        $writer->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=early,ou=people,dc=example,dc=com'),
            new Attribute(
                'cn',
                'early',
            ),
        )));
        $writer->store(EntryFixture::withUuid(new Entry(
            new Dn(self::EXAMPLE),
            new Attribute(
                'dc',
                'example',
            ),
        )));

        self::assertSame(
            [$container->get(NamingContextKeys::class)->keyOf(new Dn(self::EXAMPLE))],
            array_values(array_unique($this->storedKeys())),
        );
    }

    public function test_storing_an_entry_outside_every_declared_context_is_refused(): void
    {
        $writer = $this->keyed([self::EXAMPLE])->get(WriteEntryInterface::class);

        $this->expectException(OutsideNamingContextException::class);

        $writer->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=x,dc=elsewhere'),
            new Attribute(
                'cn',
                'x',
            ),
        )));
    }

    /**
     * @param list<string> $contexts
     */
    private function storeUnder(
        array $contexts,
        string $dn,
    ): void {
        $this->keyed($contexts)
            ->get(WriteEntryInterface::class)
            ->store(EntryFixture::withUuid(new Entry(
                new Dn($dn),
                new Attribute(
                    'cn',
                    'x',
                ),
            )));
    }

    /**
     * @param list<string> $contexts
     */
    private function keyed(array $contexts): Container
    {
        $container = $this->container($contexts);
        $container->get(NamingContextKeyStoreInterface::class)->mint();

        return $container;
    }

    /**
     * @param list<string> $contexts
     */
    private function container(array $contexts): Container
    {
        return Container::forServer(
            new ServerOptions(new DatabaseConfig(
                PdoConfig::forSqlite(':memory:'),
                $contexts,
            )),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($this->pdo)],
        );
    }

    /**
     * @return list<string>
     */
    private function recordedSuffixes(): array
    {
        $statement = $this->pdo->query('SELECT lc_suffix FROM naming_contexts ORDER BY lc_suffix');
        self::assertNotFalse($statement);

        return array_values(array_filter(
            $statement->fetchAll(PDO::FETCH_COLUMN),
            is_string(...),
        ));
    }

    private function storedKeyOf(string $lcDn): int
    {
        $statement = $this->pdo->prepare('SELECT naming_context_id FROM entries WHERE lc_dn = ?');
        self::assertNotFalse($statement);
        $statement->execute([$lcDn]);
        $key = $statement->fetchColumn();
        self::assertIsNumeric($key);

        return (int) $key;
    }

    /**
     * @return list<int>
     */
    private function storedKeys(): array
    {
        $statement = $this->pdo->query('SELECT naming_context_id FROM entries');
        self::assertNotFalse($statement);

        return array_values(array_map(
            static fn(mixed $key): int => is_numeric($key)
                ? (int) $key
                : 0,
            $statement->fetchAll(PDO::FETCH_COLUMN),
        ));
    }
}

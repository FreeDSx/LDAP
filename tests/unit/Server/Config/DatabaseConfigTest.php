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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class DatabaseConfigTest extends TestCase
{
    private const NAMING_CONTEXTS = ['dc=example,dc=com'];

    public function test_it_keeps_the_storage_it_was_given(): void
    {
        $storage = PdoConfig::forSqlite(':memory:');

        self::assertSame(
            $storage,
            (new DatabaseConfig(
                $storage,
                self::NAMING_CONTEXTS,
            ))->getStorageConfig(),
        );
    }

    public function test_a_sqlite_database_is_the_same_as_one_built_from_its_pdo_config(): void
    {
        self::assertEquals(
            new DatabaseConfig(
                PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
                self::NAMING_CONTEXTS,
            ),
            DatabaseConfig::forSqlite(
                '/var/lib/ldap.sqlite',
                self::NAMING_CONTEXTS,
            ),
        );
    }

    public function test_a_mysql_database_is_the_same_as_one_built_from_its_pdo_config(): void
    {
        self::assertEquals(
            new DatabaseConfig(
                PdoConfig::forMysql(
                    'mysql:host=localhost;dbname=ldap',
                    'ldap',
                    'secret',
                ),
                self::NAMING_CONTEXTS,
            ),
            DatabaseConfig::forMysql(
                'mysql:host=localhost;dbname=ldap',
                'ldap',
                'secret',
                self::NAMING_CONTEXTS,
            ),
        );
    }

    public function test_an_in_memory_database_is_the_same_as_one_built_from_its_storage_config(): void
    {
        self::assertEquals(
            new DatabaseConfig(
                new InMemoryStorageConfig(),
                self::NAMING_CONTEXTS,
            ),
            DatabaseConfig::inMemory(self::NAMING_CONTEXTS),
        );
    }

    public function test_it_can_set_another_storage(): void
    {
        $storage = PdoConfig::forSqlite(':memory:');
        $subject = DatabaseConfig::inMemory(self::NAMING_CONTEXTS);

        $subject->setStorageConfig($storage);

        self::assertSame(
            $storage,
            $subject->getStorageConfig(),
        );
    }

    public function test_it_keeps_the_declared_naming_contexts_as_spelled(): void
    {
        $subject = DatabaseConfig::inMemory([
            'DC=Example,dc=com',
            new Dn('o=Acme'),
        ]);

        self::assertSame(
            [
                'DC=Example,dc=com',
                'o=Acme',
            ],
            array_map(
                static fn(Dn $suffix): string => $suffix->toString(),
                $subject->getNamingContexts(),
            ),
        );
    }

    public function test_setting_the_naming_contexts_replaces_those_declared(): void
    {
        $subject = DatabaseConfig::inMemory(['dc=example,dc=com']);

        $subject->setNamingContexts(['o=acme']);

        self::assertSame(
            ['o=acme'],
            array_map(
                static fn(Dn $suffix): string => $suffix->toString(),
                $subject->getNamingContexts(),
            ),
        );
    }

    /**
     * @param list<string> $suffixes
     */
    #[DataProvider('undeclarableNamingContextsProvider')]
    public function test_it_refuses_naming_contexts_an_entry_could_not_fall_in_exactly_one_of(
        array $suffixes,
        string $message,
    ): void {
        self::expectException(InvalidArgumentException::class);
        self::expectExceptionMessage($message);

        DatabaseConfig::inMemory($suffixes);
    }

    /**
     * @return iterable<string, array{list<string>, string}>
     */
    public static function undeclarableNamingContextsProvider(): iterable
    {
        yield 'none' => [
            [],
            'A database must declare at least one naming context.',
        ];
        yield 'not a DN' => [
            ['not a dn'],
            'The naming context "not a dn" is not a valid DN.',
        ];
        yield 'a suffix followed by one that is not a DN' => [
            ['o=acme', 'not a dn'],
            'The naming context "not a dn" is not a valid DN.',
        ];
        yield 'the root DSE' => [
            [''],
            'The root DSE cannot be declared as a naming context.',
        ];
        yield 'the same suffix spelled twice' => [
            ['dc=example,dc=com', 'DC=EXAMPLE,DC=COM'],
            'The naming context "DC=EXAMPLE,DC=COM" overlaps "dc=example,dc=com".',
        ];
        yield 'a suffix nested in another' => [
            ['dc=example,dc=com', 'ou=people,dc=example,dc=com'],
            'The naming context "ou=people,dc=example,dc=com" overlaps "dc=example,dc=com".',
        ];
        yield 'a suffix holding another' => [
            ['ou=people,dc=example,dc=com', 'dc=com'],
            'The naming context "dc=com" overlaps "ou=people,dc=example,dc=com".',
        ];
    }

    /**
     * @param list<string> $suffixes
     */
    #[DataProvider('undeclarableNamingContextsProvider')]
    public function test_a_refused_replacement_keeps_the_naming_contexts_already_declared(
        array $suffixes,
        string $message,
    ): void {
        $subject = DatabaseConfig::inMemory(['o=prior']);

        try {
            $subject->setNamingContexts($suffixes);
            self::fail('The replacement should have been refused.');
        } catch (InvalidArgumentException $e) {
            self::assertSame(
                $message,
                $e->getMessage(),
            );
        }

        self::assertSame(
            ['o=prior'],
            array_map(
                static fn(Dn $suffix): string => $suffix->toString(),
                $subject->getNamingContexts(),
            ),
        );
    }
}

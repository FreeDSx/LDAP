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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredAccessSettings;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use PDO;
use PDOStatement;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_column;

/**
 * Reads the administrators and access rules from a database another server process changes meanwhile.
 */
final class StoredAccessSettingsSqliteTest extends TestCase
{
    private const FIRST = 'cn=first,dc=foo,dc=bar';

    private const SECOND = 'cn=second,dc=foo,dc=bar';

    private ThrowawaySqliteDatabase $database;

    private Container $container;

    private StoredAccessSettings $subject;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        $this->container = Container::forServer($this->options());
        $this->container->get(DirectoryPreparationInterface::class)->prepareToServe();
        $this->subject = $this->container->get(StoredAccessSettings::class);
    }

    protected function tearDown(): void
    {
        // Windows cannot delete a database that is still open.
        unset(
            $this->subject,
            $this->container,
        );
        $this->database->drop();
    }

    public function test_a_change_is_seen_midway_through_a_search_that_began_before_it(): void
    {
        $search = $this->beginSearch();
        $this->changeInAnotherProcess(self::SECOND);

        $seenBySearch = $this->storedAccess($this->container)
            ->get(AccessSection::ADMINISTRATOR)
            ?->getValues();
        $current = $this->subject->current()?->getAdministrators();
        $search->closeCursor();

        self::assertSame(
            [
                [self::FIRST],
                [self::SECOND],
            ],
            [
                $seenBySearch,
                $current,
            ],
        );
    }

    public function test_a_rule_added_midway_through_a_search_is_seen(): void
    {
        $search = $this->beginSearch();
        Container::forServer($this->options())
            ->get(WriteEntryInterface::class)
            ->store(EntryFixture::withUuid(AccessRuleFixture::deny('hide everything')));

        $rules = $this->subject->current()?->getRules();
        $search->closeCursor();

        self::assertSame(
            ['hide everything'],
            array_column(
                $rules ?? [],
                'name',
            ),
        );
    }

    /**
     * An unfinished result keeps the connection on the snapshot the search began with.
     */
    private function beginSearch(): PDOStatement
    {
        $statement = $this->container->get(PdoConnection::class)->usingPdo(
            static fn(PDO $pdo): PDOStatement|false => $pdo->query('SELECT * FROM entries'),
        );
        self::assertInstanceOf(
            PDOStatement::class,
            $statement,
        );
        self::assertIsArray($statement->fetch(PDO::FETCH_ASSOC));

        return $statement;
    }

    private function changeInAnotherProcess(string $administrator): void
    {
        $other = Container::forServer($this->options());
        $other->get(WriteEntryInterface::class)->store($this->storedAccess($other)->set(
            AccessSection::ADMINISTRATOR,
            $administrator,
        ));
    }

    private function storedAccess(Container $container): Entry
    {
        return $container
            ->get(ReadEntryInterface::class)
            ->find(ConfigDn::Access->dn()->normalize())
            ?? throw new RuntimeException('The access settings are not stored.');
    }

    private function options(): ServerOptions
    {
        return new ServerOptions(
            TestServerOptions::database($this->database->config()),
            initialSettings: (new InitialSettings())->setAccess(new AccessSettings([self::FIRST])),
        );
    }
}

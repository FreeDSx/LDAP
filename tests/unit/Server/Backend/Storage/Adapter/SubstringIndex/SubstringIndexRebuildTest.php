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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\NoSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexChooser;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexRebuild;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\TrigramSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use PDO;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Pdo\SqliteTableNamesTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SubstringIndexRebuildTest extends TestCase
{
    use SqliteTableNamesTrait;

    private PDO $pdo;

    private Container $container;

    private PdoSchema $schema;

    protected function setUp(): void
    {
        $this->pdo = new PDO('sqlite::memory:');
        $this->pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION,
        );
    }

    public function test_before_restore_empties_the_index_and_records_it(): void
    {
        $this->open(SubstringIndexMode::Trigram);
        $this->storeTrigram();

        $this->rebuild()->beforeRestore();

        self::assertSame(
            [0, 'trigram'],
            [
                $this->trigramRows(),
                $this->schema->recordedSubstringIndex($this->pdo),
            ],
        );
    }

    public function test_a_rebuild_rolled_back_keeps_the_index_and_its_record(): void
    {
        $this->open(SubstringIndexMode::Trigram);
        $this->storeTrigram();
        $this->schema->recordSubstringIndex(
            $this->pdo,
            new NoSubstringIndex(),
        );

        try {
            $this->container->get(PdoConnection::class)->atomic(function (): void {
                $this->rebuild()->beforeRestore();

                throw new RuntimeException('The rebuild failed.');
            });
        } catch (RuntimeException) {
        }

        self::assertSame(
            [1, 'none'],
            [
                $this->trigramRows(),
                $this->schema->recordedSubstringIndex($this->pdo),
            ],
        );
    }

    public function test_after_commit_drops_what_the_other_indexes_left(): void
    {
        $this->open(SubstringIndexMode::None);

        $this->rebuild()->afterCommit();

        self::assertNotContains(
            'entry_attribute_trigrams',
            $this->tableNames($this->pdo),
        );
    }

    public function test_after_commit_leaves_an_index_that_is_still_in_use_in_place(): void
    {
        $this->open(SubstringIndexMode::None);
        $connection = $this->createMock(PdoConnection::class);
        $connection
            ->expects(self::once())
            ->method('usingPdo')
            ->willThrowException(new StorageBusyException('The table is in use.'));
        $subject = new SubstringIndexRebuild(
            $connection,
            $this->schema,
            new SqliteDialect(),
            $this->container->get(SubstringIndexChooser::class),
            new NoSubstringIndex(),
            true,
        );

        $subject->afterCommit();
    }

    public function test_without_schema_initialization_it_neither_records_nor_drops(): void
    {
        $this->open(
            SubstringIndexMode::None,
            false,
        );

        $this->rebuild()->beforeRestore();
        $this->rebuild()->afterCommit();

        self::assertSame(
            [true, null],
            [
                in_array(
                    'entry_attribute_trigrams',
                    $this->tableNames($this->pdo),
                    true,
                ),
                $this->schema->recordedSubstringIndex($this->pdo),
            ],
        );
    }

    private function open(
        SubstringIndexMode $mode,
        bool $initializesSchema = true,
    ): void {
        $this->container = Container::forServer(
            TestServerOptions::forStorage(
                PdoConfig::forSqlite(':memory:')
                    ->setSubstringIndexMode($mode)
                    ->setInitializeSchema($initializesSchema),
            ),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($this->pdo)],
        );
        $this->schema = $this->container->get(PdoSchema::class);
        $this->schema->apply(
            $this->pdo,
            new TrigramSubstringIndex(),
        );
    }

    private function rebuild(): SubstringIndexRebuild
    {
        return $this->container->get(SubstringIndexRebuild::class);
    }

    private function storeTrigram(): void
    {
        $this->pdo->exec(<<<SQL
            INSERT INTO entry_attribute_trigrams (owner_entry_id, attr_name_lower, trigram, naming_context_id)
            VALUES (1, 'cn', 'smi', 1)
            SQL);
    }

    private function trigramRows(): mixed
    {
        $statement = $this->pdo->query('SELECT COUNT(*) FROM entry_attribute_trigrams');
        self::assertNotFalse($statement);

        return $statement->fetchColumn();
    }
}

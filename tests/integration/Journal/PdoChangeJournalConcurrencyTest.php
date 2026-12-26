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

namespace Tests\Integration\FreeDSx\Ldap\Journal;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionLoss;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoStatementPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTransactor;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\PdoChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\PdoJournalGeneration;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use PDO;
use Tests\Support\FreeDSx\Ldap\Journal\JournalConcurrencyTestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;

final class PdoChangeJournalConcurrencyTest extends JournalConcurrencyTestCase
{
    private ThrowawaySqliteDatabase $database;

    protected function tearDown(): void
    {
        // Teardown still runs when setUp skipped before making a database.
        if (isset($this->database)) {
            $this->database->drop();
        }
    }

    protected function prepareJournalStore(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();

        // Create the schema once, up front, then drop the connection before forking so no handle is inherited.
        $pdo = $this->connect();
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply($pdo);
        unset($pdo);
    }

    protected function makeJournal(): ChangeJournalInterface
    {
        $dialect = new SqliteDialect();
        $provider = new SharedPdoConnectionProvider($this->connect());

        $errors = new PdoErrorFactory(PdoDriver::Sqlite);
        $connectionLoss = new ConnectionLoss(
            $provider,
            $errors,
        );
        $connection = new PdoConnection(
            $provider,
            new PdoStatementPool(
                $provider,
                $errors,
                $connectionLoss,
            ),
            new PdoTransactor(
                $provider,
                $dialect,
                $errors,
                $connectionLoss,
            ),
        );

        return new PdoChangeJournal(
            $connection,
            $dialect,
            new PdoJournalGeneration(
                $dialect,
                $connection,
            ),
            new ReplicaId('node'),
        );
    }

    private function connect(): PDO
    {
        $pdo = $this->database->connect();
        // WAL + a generous busy timeout: concurrent BEGIN IMMEDIATE writers wait for the lock instead of erroring.
        $pdo->exec('PRAGMA journal_mode=WAL');
        $pdo->exec('PRAGMA busy_timeout=10000');

        return $pdo;
    }
}

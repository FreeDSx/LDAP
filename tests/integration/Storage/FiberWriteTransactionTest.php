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

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\LdifParser;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Backend\Write\Replay\WriteRequestReplayer;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\ServerOptions;
use PDO;
use PDOException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Throwable;

use function count;

/**
 * A write transaction left open while other clients run would have the next write block the process it needs to end.
 */
final class FiberWriteTransactionTest extends TestCase
{
    /**
     * Enough for a subtree delete to pause between two transactions.
     */
    private const CHILDREN = 1_100;

    private const PAUSES_BETWEEN_RETRIES = 15;

    private const CHANGES = <<<LDIF
        version: 1

        dn: cn=new,dc=foo,dc=bar
        changetype: add
        objectClass: person
        cn: new
        sn: new

        dn: cn=new,dc=foo,dc=bar
        changetype: modify
        replace: sn
        sn: changed
        -

        dn: cn=new,dc=foo,dc=bar
        changetype: modrdn
        newrdn: cn=renamed
        deleteoldrdn: 1

        dn: cn=renamed,dc=foo,dc=bar
        changetype: delete

        dn: ou=people,dc=foo,dc=bar
        control: 1.2.840.113556.1.4.805 true
        changetype: delete

        LDIF;

    private ThrowawaySqliteDatabase $database;

    private Container $container;

    private LdapServer $server;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        $options = $this->options($this->database->config());
        $this->container = Container::forServer($options);
        $this->server = new LdapServer(
            $options,
            $this->container,
        );
        $this->server->seed(new StringLdifLoader(self::seed()));
    }

    protected function tearDown(): void
    {
        // Windows cannot delete a database that a connection still holds open.
        unset(
            $this->container,
            $this->server,
        );
        $this->database->drop();
    }

    public function test_the_database_is_free_whenever_a_write_lets_another_task_run(): void
    {
        $tasks = $this->container->get(EventLoopTaskSpawner::class);
        $turnsDuringWrites = 0;
        $turnsLocked = 0;
        $failure = null;

        $tasks->runLoop(function () use ($tasks, &$turnsDuringWrites, &$turnsLocked, &$failure): void {
            $isWriting = true;
            $tasks->spawn(function () use (&$isWriting, &$failure): void {
                try {
                    $this->container->get(WriteRequestReplayer::class)->apply(
                        $this->container->get(LdifParser::class)->parse(new StringLdifLoader(self::CHANGES)),
                    );
                } catch (Throwable $e) {
                    $failure = $e;
                } finally {
                    $isWriting = false;
                }
            });

            $other = $this->database->connect();
            $other->exec('PRAGMA busy_timeout = 0');
            while ($isWriting) {
                $this->container->get(EventLoop::class)->sleep(0.0);
                $turnsDuringWrites += (int) $isWriting;
                $turnsLocked += (int) self::isLocked($other);
            }
        });

        self::assertNull($failure);
        self::assertGreaterThan(
            0,
            $turnsDuringWrites,
        );
        self::assertSame(
            0,
            $turnsLocked,
        );
        self::assertNull($this->container->get(ReadEntryInterface::class)->find(new Dn('ou=people,dc=foo,dc=bar')));
    }

    public function test_other_tasks_read_while_a_write_waits_for_a_lock_of_another_process(): void
    {
        $tasks = $this->container->get(EventLoopTaskSpawner::class);
        $log = new CallLog();

        $tasks->runLoop(function () use ($tasks, $log): void {
            $otherProcess = $this->database->connect();
            $otherProcess->exec('BEGIN IMMEDIATE');
            $tasks->spawn(function () use ($log): void {
                $this->server->applyChanges(new StringLdifLoader(self::CHANGES));
                $log->record('changes applied');
            });

            for ($turn = 0; $turn < 3; $turn++) {
                $this->container->get(EventLoop::class)->sleep(0.0);
                self::assertNotNull(
                    $this->container->get(ReadEntryInterface::class)->find(new Dn('ou=people,dc=foo,dc=bar')),
                );
            }
            $log->record('lock released');
            $otherProcess->exec('COMMIT');
        });

        self::assertSame(
            ['lock released', 'changes applied'],
            $log->entries,
        );
        self::assertNull($this->container->get(ReadEntryInterface::class)->find(new Dn('ou=people,dc=foo,dc=bar')));
    }

    public function test_a_write_pauses_for_the_lock_rather_than_waiting_inside_the_database(): void
    {
        $sleeper = new RecordingSleeper();
        $connection = Container::forServer(
            $this->options($this->database->config()->setSqliteBusyTimeout(20)),
            [SleeperInterface::class => $sleeper],
        )->get(PdoConnection::class);
        $otherProcess = $this->database->connect();
        $otherProcess->exec('BEGIN IMMEDIATE');
        $failure = null;

        try {
            $connection->atomic(static fn() => null);
        } catch (StorageBusyException $e) {
            $failure = $e;
        }

        self::assertNotNull($failure);
        self::assertGreaterThan(
            self::PAUSES_BETWEEN_RETRIES,
            count($sleeper->durations),
        );
    }

    public function test_another_task_runs_while_the_journal_is_pruned(): void
    {
        $tasks = $this->container->get(EventLoopTaskSpawner::class);
        $journal = $this->container->get(ChangeJournalInterface::class);
        $log = new CallLog();

        $tasks->runLoop(static function () use ($tasks, $journal, $log): void {
            $tasks->spawn(static fn() => $log->record('other task'));
            $journal->prune(new RetentionPolicy(maxRecords: 1));
            $log->record('journal pruned');
        });

        self::assertSame(
            ['other task', 'journal pruned'],
            $log->entries,
        );
    }

    public function test_another_task_runs_while_the_running_server_applies_changes_itself(): void
    {
        $tasks = $this->container->get(EventLoopTaskSpawner::class);
        $log = new CallLog();

        $tasks->runLoop(function () use ($tasks, $log): void {
            $tasks->spawn(static fn() => $log->record('other task'));
            $this->server->applyChanges(new StringLdifLoader(self::CHANGES));
            $log->record('changes applied');
        });

        self::assertSame(
            ['other task', 'changes applied'],
            $log->entries,
        );
        self::assertNull($this->container->get(ReadEntryInterface::class)->find(new Dn('ou=people,dc=foo,dc=bar')));
    }

    private function options(PdoConfig $config): ServerOptions
    {
        return TestServerOptions::defaults()
            ->setDatabaseConfig(TestServerOptions::database($config))
            ->setRunnerConfig(RunnerConfig::forFiber())
            ->setChangeJournalConfig(new ChangeJournalConfig());
    }

    private static function isLocked(PDO $other): bool
    {
        try {
            $other->exec('BEGIN IMMEDIATE');
            $other->exec('ROLLBACK');
        } catch (PDOException) {
            return true;
        }

        return false;
    }

    private static function seed(): string
    {
        $ldif = <<<LDIF
            version: 1

            dn: dc=foo,dc=bar
            objectClass: domain
            dc: foo

            dn: ou=people,dc=foo,dc=bar
            objectClass: organizationalUnit
            ou: people


            LDIF;

        for ($child = 0; $child < self::CHILDREN; $child++) {
            $ldif .= "dn: cn=c$child,ou=people,dc=foo,dc=bar\nobjectClass: person\ncn: c$child\nsn: c\n\n";
        }

        return $ldif;
    }
}

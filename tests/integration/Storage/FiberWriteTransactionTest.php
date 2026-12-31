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
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\SerializedEntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Pdo\QueryWorkerProcesses;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

/**
 * Writes of tasks that share one process with the clients that read.
 */
final class FiberWriteTransactionTest extends TestCase
{
    /**
     * Enough for a subtree delete to pause between two transactions.
     */
    private const CHILDREN = 1_100;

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

    public function test_other_tasks_read_while_a_write_waits_for_a_lock_of_another_process(): void
    {
        $tasks = $this->container->get(EventLoopTaskSpawner::class);
        $log = new CallLog();

        $tasks->runLoop(function () use ($tasks, $log): void {
            // A process that has yet to start would only ask for the lock after it is released.
            $this->container->get(SerializedEntryWriter::class)->atomic(static fn(): null => null);
            $otherProcess = $this->database->connect();
            $otherProcess->exec('BEGIN IMMEDIATE');
            $tasks->spawn(function () use ($log): void {
                $this->server->applyChanges(new StringLdifLoader(self::CHANGES));
                $log->record('changes applied');
            });

            for ($turn = 0; $turn < 5; $turn++) {
                $this->container->get(EventLoop::class)->sleep(0.01);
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

    public function test_the_first_read_of_the_journal_generation_starts_no_process_of_its_own(): void
    {
        $processes = [];

        $this->container->get(EventLoopTaskSpawner::class)->runLoop(function () use (&$processes): void {
            $this->container->get(SerializedEntryWriter::class)->atomic(static fn(): null => null);
            $processes[] = QueryWorkerProcesses::ids();
            $this->container->get(ChangeJournalInterface::class)->generation();
            $processes[] = QueryWorkerProcesses::ids();
        });

        self::assertCount(
            1,
            $processes[0],
        );
        self::assertSame(
            $processes[0],
            $processes[1],
        );
    }

    public function test_the_journal_is_pruned_once_a_write_that_is_under_way_has_ended(): void
    {
        $tasks = $this->container->get(EventLoopTaskSpawner::class);
        $journal = $this->container->get(ChangeJournalInterface::class);
        $writer = $this->container->get(SerializedEntryWriter::class);
        $log = new CallLog();

        $tasks->runLoop(function () use ($tasks, $journal, $writer, $log): void {
            $tasks->spawn(fn() => $writer->atomic(function () use ($writer, $log): void {
                $writer->remove(new Dn('cn=c1,ou=people,dc=foo,dc=bar'));
                $this->container->get(EventLoop::class)->sleep(0.01);
                $log->record('written');
            }));
            $tasks->spawn(static function () use ($journal, $log): void {
                $journal->prune(new RetentionPolicy(maxRecords: 1));
                $log->record('pruned');
            });
        });

        self::assertSame(
            ['written', 'pruned'],
            $log->entries,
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
            ->setRunnerConfig(RunnerConfig::forFiber(1))
            ->setChangeJournalConfig(new ChangeJournalConfig());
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

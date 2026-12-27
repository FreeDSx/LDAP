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
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Write\Replay\WriteRequestReplayer;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PDO;
use PDOException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Throwable;

/**
 * A write transaction left open while other clients run would have the next write block the process it needs to end.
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
        $options = TestServerOptions::defaults()
            ->setDatabaseConfig(TestServerOptions::database($this->database->config()))
            ->setRunnerConfig(RunnerConfig::forFiber());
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

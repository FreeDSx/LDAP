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

use Closure;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\SqliteStatementPause;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\StatementPauseInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListCounts;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\EventLoopSleeper;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function defined;

final class PausedReadsTest extends TestCase
{
    private const BASE = 'dc=foo,dc=bar';

    private const PEOPLE = 'ou=people,dc=foo,dc=bar';

    private const LDIF = <<<LDIF
        version: 1

        dn: dc=foo,dc=bar
        objectClass: domain
        dc: foo

        dn: ou=people,dc=foo,dc=bar
        objectClass: organizationalUnit
        ou: people

        dn: cn=person1,ou=people,dc=foo,dc=bar
        objectClass: person
        cn: person1
        sn: surname2

        dn: cn=person2,ou=people,dc=foo,dc=bar
        objectClass: person
        cn: person2
        sn: surname1

        dn: cn=person3,ou=people,dc=foo,dc=bar
        objectClass: person
        cn: person3
        sn: surname1

        dn: cn=person4,ou=people,dc=foo,dc=bar
        objectClass: person
        cn: person4
        sn: surname3

        dn: cn=group,dc=foo,dc=bar
        objectClass: groupOfNames
        cn: group
        member: cn=person3,ou=people,dc=foo,dc=bar
        member: cn=person1,ou=people,dc=foo,dc=bar

        LDIF;

    private ThrowawaySqliteDatabase $database;

    private EventLoopTaskSpawner $tasks;

    /**
     * Reads the directory without a pause.
     */
    private Container $plain;

    /**
     * Pauses on every row that a statement goes over.
     */
    private Container $pausing;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        if (defined('SWOOLE_HOOK_PDO_SQLITE')) {
            self::markTestSkipped('The SQLite driver of this Swoole build cannot call back into PHP.');
        }

        $options = $this->options(RunnerConfig::forPcntl());
        $this->plain = Container::forServer($options);
        (new LdapServer(
            $options,
            $this->plain,
        ))->seed(new StringLdifLoader(self::LDIF));

        $loop = EventLoop::create();
        $this->tasks = new EventLoopTaskSpawner($loop);
        $this->pausing = Container::forServer(
            $this->options(RunnerConfig::forFiber()),
            [
                EventLoop::class => $loop,
                EventLoopTaskSpawner::class => $this->tasks,
                StatementPauseInterface::class => new SqliteStatementPause(
                    new EventLoopSleeper(
                        $loop,
                        $this->tasks,
                    ),
                    0,
                ),
            ],
        );
    }

    protected function tearDown(): void
    {
        // Windows cannot delete a database that a connection still holds open.
        unset(
            $this->plain,
            $this->pausing,
            $this->tasks,
        );
        $this->database->drop();
    }

    /**
     * @return iterable<string, array{StorageListOptions, int}>
     */
    public static function listsProvider(): iterable
    {
        $bySurname = [
            SortKey::ascending('sn'),
            SortKey::descending('cn'),
        ];
        $undecidable = Filters::extensible(
            'cn',
            'person1',
            '1.2.3.4',
        );

        yield 'a whole naming context' => [
            self::listOf(
                Filters::present('cn'),
                $bySurname,
            ),
            5,
        ];
        yield 'the entries below another' => [
            self::listOf(
                Filters::present('sn'),
                $bySurname,
                self::PEOPLE,
            ),
            4,
        ];
        yield 'the entries below another by a filter SQL cannot decide' => [
            self::listOf(
                $undecidable,
                $bySurname,
                self::PEOPLE,
            ),
            5,
        ];
        yield 'a whole naming context by a filter SQL cannot decide' => [
            self::listOf(
                $undecidable,
                $bySurname,
            ),
            7,
        ];
        yield 'the children of an entry' => [
            self::listOf(
                Filters::present('sn'),
                $bySurname,
                self::PEOPLE,
                false,
            ),
            4,
        ];
        yield 'a filter that refuses every entry' => [
            self::listOf(
                Filters::and(
                    Filters::present('sn'),
                    Filters::not(Filters::present('sn')),
                ),
                $bySurname,
            ),
            0,
        ];
        yield 'the members of a group' => [
            self::listOf(
                Filters::equal(
                    'memberOf',
                    'cn=group,' . self::BASE,
                ),
                $bySurname,
            ),
            2,
        ];
        yield 'an order by group' => [
            self::listOf(
                Filters::present('cn'),
                [SortKey::ascending('memberOf')],
            ),
            5,
        ];
        yield 'an unsorted list that reads a set of values' => [
            self::listOf(Filters::not(Filters::present('sn'))),
            3,
        ];
        yield 'an unsorted list that reads a set of links' => [
            self::listOf(Filters::present('member')),
            1,
        ];
    }

    #[DataProvider('listsProvider')]
    public function test_a_list_lets_another_task_run_and_reads_the_same_entries(
        StorageListOptions $options,
        int $count,
    ): void {
        $expected = self::listedDNs(
            $this->plain,
            $options,
        );

        self::assertCount(
            $count,
            $expected,
        );
        self::assertSame(
            $expected,
            $this->besideAnotherTask(fn(): array => self::listedDNs(
                $this->pausing,
                $options,
            )),
        );
    }

    public function test_a_count_of_children_lets_another_task_run_and_counts_the_same_entries(): void
    {
        self::assertSame(
            4,
            $this->besideAnotherTask(fn(): ?int => $this->pausing->get(ListCounts::class)->listed(
                self::listOf(
                    Filters::present('sn'),
                    base: self::PEOPLE,
                    subtree: false,
                ),
            )),
        );
    }

    public function test_no_other_task_runs_during_a_list_inside_a_transaction(): void
    {
        $log = new CallLog();

        $this->tasks->runLoop(function () use ($log): void {
            $this->tasks->spawn(static fn() => $log->record('other task'));
            $this->pausing->get(PdoConnection::class)->atomic(function () use ($log): void {
                self::listedDNs(
                    $this->pausing,
                    self::listOf(
                        Filters::present('cn'),
                        [SortKey::ascending('sn')],
                    ),
                );
                $log->record('transaction');
            });
        });

        self::assertSame(
            ['transaction', 'other task'],
            $log->entries,
        );
    }

    public function test_a_count_of_those_ahead_lets_another_task_run_and_counts_the_same_entries(): void
    {
        self::assertSame(
            2,
            $this->besideAnotherTask(fn(): ?int => $this->pausing->get(ListCounts::class)->ahead(
                self::listOf(
                    Filters::present('sn'),
                    [SortKey::ascending('sn')],
                ),
                'surname2',
            )),
        );
    }

    /**
     * @template TResult
     *
     * @param Closure(): TResult $read
     *
     * @return TResult
     */
    private function besideAnotherTask(Closure $read): mixed
    {
        $log = new CallLog();
        $results = [];

        $this->tasks->runLoop(function () use ($read, $log, &$results): void {
            $this->tasks->spawn(static fn() => $log->record('other task'));
            $results[] = $read();
            $log->record('read');
        });

        self::assertSame(
            ['other task', 'read'],
            $log->entries,
        );
        self::assertArrayHasKey(
            0,
            $results,
        );

        return $results[0];
    }

    /**
     * @param list<SortKey> $sortKeys
     */
    private static function listOf(
        FilterInterface $filter,
        array $sortKeys = [],
        string $base = self::BASE,
        bool $subtree = true,
    ): StorageListOptions {
        return new StorageListOptions(
            scope: new ListScope(
                new Dn($base),
                $subtree,
            ),
            filter: $filter,
            sortKeys: $sortKeys,
        );
    }

    /**
     * @return list<string>
     */
    private static function listedDNs(
        Container $container,
        StorageListOptions $options,
    ): array {
        $entryDNs = [];

        foreach ($container->get(EntryLister::class)->list($options)->entries() as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
        }

        return $entryDNs;
    }

    private function options(RunnerConfig $runner): ServerOptions
    {
        return TestServerOptions::defaults()
            ->setDatabaseConfig(TestServerOptions::database($this->database->config()))
            ->setRunnerConfig($runner);
    }
}

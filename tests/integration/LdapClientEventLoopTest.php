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

namespace Tests\Integration\FreeDSx\Ldap;

use Closure;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Socket\Io\Waiter\ReactWaiter;
use FreeDSx\Socket\Io\Waiter\RevoltWaiter;
use FreeDSx\Socket\Io\Waiter\StreamWaiterInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use React\EventLoop\Loop;
use Revolt\EventLoop;
use SplQueue;
use Tests\Support\FreeDSx\Ldap\TestWorker;

use function React\Async\async;
use function React\Async\await;
use function usleep;

final class LdapClientEventLoopTest extends ServerTestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        static::initSharedServer(
            'ldap-server',
            'tcp',
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    /**
     * @return array<string, array{StreamWaiterInterface, Closure(Closure(): void): mixed}>
     */
    public static function eventLoopProvider(): array
    {
        return [
            'ReactPHP' => [
                new ReactWaiter(),
                Loop::futureTick(...),
            ],
            'Revolt' => [
                new RevoltWaiter(),
                EventLoop::queue(...),
            ],
        ];
    }

    /**
     * @param Closure(Closure(): void): mixed $queueTask
     */
    #[DataProvider('eventLoopProvider')]
    public function test_other_tasks_run_while_a_search_waits(
        StreamWaiterInterface $waiter,
        Closure $queueTask,
    ): void {
        $client = $this->clientOn($waiter);
        /** @var SplQueue<string> $finished */
        $finished = new SplQueue();
        $queueTask(static fn() => $finished->enqueue('another task'));
        self::useUpTurn($waiter);

        $entries = $client->search(Operations::search(Filters::equal(
            'cn',
            'user',
        )));
        $finished->enqueue((string) $entries->first()?->getDn());

        self::assertSame(
            [
                'another task',
                self::USER_DN,
            ],
            iterator_to_array($finished),
        );
    }

    public function test_a_client_stays_logged_in_when_a_task_is_cancelled_during_its_search(): void
    {
        $waiter = new ReactWaiter();
        $client = $this->clientOn($waiter);
        self::useUpTurn($waiter);
        $search = async(static fn() => $client->search(Operations::search(Filters::present('objectClass'))))();
        $search->cancel();

        $failure = null;
        try {
            await($search);
        } catch (ConnectionException $e) {
            $failure = $e;
        }

        self::assertNotNull($failure);
        self::assertSame(
            'dn:' . self::USER_DN,
            $client->whoami(),
        );
    }

    /**
     * The next request then waits even when its answer is already there.
     */
    private static function useUpTurn(StreamWaiterInterface $waiter): void
    {
        while (!$waiter->isTurnOver()) {
            usleep(1_000);
        }
    }

    private function clientOn(StreamWaiterInterface $waiter): LdapClient
    {
        $client = $this->getClient((new ClientOptions())
            ->setServers(['127.0.0.1'])
            ->setPort(TestWorker::port())
            ->setBaseDn('dc=foo,dc=bar')
            ->setSslValidateCert(false)
            ->setStreamWaiter($waiter));
        $client->startTls();
        $client->bind(
            self::USER_DN,
            '12345',
        );

        return $client;
    }
}

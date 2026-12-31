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

use Closure;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\PagingControl;
use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Decoder\ResponseMessageDecoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\SerializedEntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Socket\Io\EventLoopIo;
use FreeDSx\Socket\Io\Waiter\EventLoopWaiter;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketOptions;
use FreeDSx\Socket\SocketPool;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function microtime;
use function stream_socket_pair;

use const PHP_OS_FAMILY;
use const STREAM_IPPROTO_IP;
use const STREAM_PF_INET;
use const STREAM_PF_UNIX;
use const STREAM_SOCK_STREAM;

final class FiberSharedConnectionsTest extends TestCase
{
    private const USER = 'cn=user,dc=foo,dc=bar';

    private const LDIF = <<<LDIF
        version: 1

        dn: dc=foo,dc=bar
        objectClass: domain
        dc: foo

        dn: cn=user,dc=foo,dc=bar
        objectClass: person
        cn: user
        sn: user
        userPassword: 12345

        LDIF;

    private ThrowawaySqliteDatabase $database;

    private Container $container;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        $options = $this->options();
        $this->container = Container::forServer($options);
        (new LdapServer(
            $options,
            $this->container,
        ))->seed(new StringLdifLoader(self::LDIF));
        $this->container->get(DirectoryPreparationInterface::class)->prepareToServe();
    }

    protected function tearDown(): void
    {
        // Windows cannot delete a database that a connection still holds open.
        unset($this->container);
        $this->database->drop();
    }

    /**
     * @return array<string, array{Control|null, class-string}>
     */
    public static function waitingClientProvider(): array
    {
        return [
            'after a search' => [null, SearchResultDone::class],
            'between two pages' => [new PagingControl(1), SearchResultDone::class],
            'for a change to synchronize' => [
                new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
                SyncNewCookie::class,
            ],
        ];
    }

    /**
     * @param class-string $lastResponse
     */
    #[DataProvider('waitingClientProvider')]
    public function test_a_client_that_waits_leaves_its_connection_to_the_others(
        ?Control $control,
        string $lastResponse,
    ): void {
        $this->assertConnectionIsLentAgainAfter(function (ClientQueue $client) use ($control, $lastResponse): void {
            $this->bind($client);
            $client->sendMessage(new LdapMessageRequest(
                2,
                Operations::search(Filters::present('objectClass'))->base('dc=foo,dc=bar'),
                ...($control === null ? [] : [$control]),
            ));
            do {
                $response = $client->getMessage()->getResponse();
            } while (!$response instanceof $lastResponse && !$response instanceof SearchResultDone);

            self::assertInstanceOf(
                $lastResponse,
                $response,
            );
        });
    }

    public function test_a_client_in_the_middle_of_a_sasl_bind_leaves_its_connection_to_the_others(): void
    {
        $this->assertConnectionIsLentAgainAfter(static function (ClientQueue $client): void {
            $client->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest(
                    SaslMechanism::ScramSha256->value,
                    'n,,n=user,r=clientnonce',
                ),
            ));
            $response = $client->getMessage()->getResponse();

            self::assertInstanceOf(
                BindResponse::class,
                $response,
            );
            self::assertSame(
                ResultCode::SASL_BIND_IN_PROGRESS,
                $response->getResultCode(),
            );
        });
    }

    public function test_a_client_held_back_for_a_wrong_password_leaves_its_connection_to_the_others(): void
    {
        $this->assertConnectionIsLentAgainAfter(function (ClientQueue $client): void {
            $client->sendMessage(new LdapMessageRequest(
                1,
                Operations::bind(
                    self::USER,
                    'wrong',
                ),
            ));
            $this->waitFor(
                10.0,
                $this->isFailureRecorded(...),
            );

            self::assertTrue($this->isFailureRecorded());
        });
    }

    /**
     * @param Closure(ClientQueue): void $session
     */
    private function assertConnectionIsLentAgainAfter(Closure $session): void
    {
        $before = null;
        $after = null;

        $this->container->get(EventLoopTaskSpawner::class)->runLoop(
            function () use ($session, &$before, &$after): void {
                // A process started later would hold the end of the client open too.
                $this->container->get(SerializedEntryWriter::class)->atomic(static fn() => null);
                $before = $this->connectionLentNext();
                $client = $this->connect();
                try {
                    $session($client);
                    $this->waitFor(
                        0.5,
                        function () use ($before, &$after): bool {
                            $after = $this->connectionLentNext();

                            return $after === $before;
                        },
                    );
                } finally {
                    $client->close();
                }
            },
        );

        self::assertInstanceOf(
            PDO::class,
            $before,
        );
        self::assertSame(
            $before,
            $after,
        );
    }

    private function isFailureRecorded(): bool
    {
        $entry = $this->container->get(ReadEntryInterface::class)->find(new Dn(self::USER));
        $this->container->get(PdoConnection::class)->release();

        return $entry?->get(PasswordPolicyOid::NAME_PWD_FAILURE_TIME) !== null;
    }

    private function options(): ServerOptions
    {
        $options = TestServerOptions::forStorage($this->database->config())
            ->setInitialSettings((new InitialSettings())
                ->setPasswordPolicy(new PasswordPolicy(lockout: new PasswordLockoutRules(
                    minDelay: 1,
                    maxDelay: 1,
                )))
                ->setAuth(new AuthSettings(saslMechanisms: [SaslMechanism::ScramSha256]))
                ->setReplication(new ReplicationSettings(
                    requireConfidentiality: false,
                    pollInterval: 0.05,
                )))
            ->setRunnerConfig(RunnerConfig::forFiber(1))
            ->setReplicationConfig(TestServerOptions::providerRole())
            ->setPasswordConfig(new PasswordConfig(storage: TestServerOptions::cheapHashing()));

        $rule = AccessRule::allow(
            'sync',
            10,
            [AccessRight::Control],
        );
        TestServerOptions::addRules(
            $options,
            $rule
                ->to(RuleSubject::user(self::USER))
                ->on(AccessTarget::everyEntry())
                ->forOids(Control::OID_SYNC_REQUEST),
        );

        return $options;
    }

    private function connectionLentNext(): PDO
    {
        $connection = $this->container->get(PdoConnection::class);
        $pdo = $connection->usingPdo(static fn(PDO $pdo): PDO => $pdo);
        $connection->release();

        return $pdo;
    }

    private function connect(): ClientQueue
    {
        $pair = stream_socket_pair(
            PHP_OS_FAMILY === 'Windows' ? STREAM_PF_INET : STREAM_PF_UNIX,
            STREAM_SOCK_STREAM,
            STREAM_IPPROTO_IP,
        );
        self::assertIsArray($pair);

        $io = new EventLoopIo(new EventLoopWaiter($this->container->get(EventLoop::class)));
        $handler = $this->container->get(ServerProtocolFactoryInterface::class)->make(new Socket(
            $pair[0],
            (new SocketOptions())->setIo($io),
        ));
        $this->container->get(EventLoopTaskSpawner::class)->spawn(static function () use ($handler): void {
            $handler->handle();
        });
        $pool = $this->createStub(SocketPool::class);
        $pool
            ->method('connect')
            ->willReturn(new Socket(
                $pair[1],
                (new SocketOptions())->setIo($io),
            ));

        return new ClientQueue(
            $pool,
            Container::forClient(new ClientOptions())->get(ResponseMessageDecoder::class),
        );
    }

    private function bind(ClientQueue $client): void
    {
        $client->sendMessage(new LdapMessageRequest(
            1,
            Operations::bind(
                self::USER,
                '12345',
            ),
        ));
        $client->getMessage(1);
    }

    /**
     * @param Closure(): bool $isDone
     */
    private function waitFor(
        float $seconds,
        Closure $isDone,
    ): void {
        $end = microtime(true) + $seconds;

        while (!$isDone() && microtime(true) < $end) {
            $this->container->get(EventLoop::class)->sleep(0.001);
        }
    }
}

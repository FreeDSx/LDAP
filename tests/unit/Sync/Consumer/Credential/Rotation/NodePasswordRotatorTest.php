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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Credential\Rotation;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\UpstreamProtection;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\RotationFailedReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\DerivedNodeSecret;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\RotatableBind;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonces;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonceStore;
use FreeDSx\Ldap\Sync\Consumer\Credential\Rotation\NodePasswordRotator;
use FreeDSx\Ldap\Sync\Consumer\Credential\Rotation\RotationRequest;
use FreeDSx\Ldap\Sync\Consumer\PrimaryConnectionFactory;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class NodePasswordRotatorTest extends TestCase
{
    use ServerContainerTrait;

    private const CONFIGURED = 'a-replica-secret-long-enough-for-a-node';

    private NodeNonceStore $nonces;

    private PrimaryConnectionFactory&MockObject $connections;

    private LdapClient&MockObject $client;

    private FrozenClock $clock;

    private RecordingLogger $eventLog;

    /**
     * @var list<?string>
     */
    private array $sent = [];

    protected function setUp(): void
    {
        $this->nonces = $this->fromContainer(NodeNonceStore::class);
        $this->connections = $this->createMock(PrimaryConnectionFactory::class);
        $this->client = $this->createMock(LdapClient::class);
        $this->clock = FrozenClock::fromString('2026-12-22 12:00:00');
        $this->eventLog = new RecordingLogger();
    }

    public function test_the_requested_password_is_sent_and_then_kept_as_the_current_one(): void
    {
        $this->primaryAnswers();

        self::assertTrue($this->rotator()->rotateIfRequested());

        $held = $this->nonces->read();
        self::assertNull($held->pending);
        self::assertSame(
            [DerivedNodeSecret::from(
                self::CONFIGURED,
                (string) $held->current,
            )],
            $this->sent,
        );
        self::assertSame(
            [ServerEvent::ReplicaPasswordRotated->value],
            $this->eventLog->events(),
        );
    }

    public function test_a_used_request_still_in_the_replicas_copy_is_not_acted_on_again(): void
    {
        $this->primaryAnswers();
        $subject = $this->rotator();
        $subject->rotateIfRequested();

        self::assertFalse($subject->rotateIfRequested());
        self::assertCount(
            1,
            $this->sent,
        );
    }

    public function test_nothing_is_done_without_a_request(): void
    {
        $this->connections
            ->expects(self::never())
            ->method('makeClient');

        self::assertFalse($this->rotator(stored: NodeFixture::entry())->rotateIfRequested());
        self::assertEquals(
            new NodeNonces(),
            $this->nonces->read(),
        );
    }

    #[DataProvider('refusedProvider')]
    public function test_a_replica_that_cannot_rotate_safely_reports_why_and_sends_nothing(
        BindRequest $bind,
        ClientOptions $primary,
        RotationFailedReason $reason,
    ): void {
        $this->connections
            ->expects(self::never())
            ->method('makeClient');

        self::assertFalse($this->rotator(
            $bind,
            $primary,
        )->rotateIfRequested());
        $this->assertFailedFor($reason);
        self::assertEquals(
            new NodeNonces(),
            $this->nonces->read(),
        );
    }

    /**
     * @return iterable<string, array{BindRequest, ClientOptions, RotationFailedReason}>
     */
    public static function refusedProvider(): iterable
    {
        yield 'a bind by certificate' => [
            Operations::bindSasl(mechanism: MechanismName::EXTERNAL),
            self::protectedPrimary(),
            RotationFailedReason::BindNotRotatable,
        ];
        yield 'a connection in the clear' => [
            self::nodeBind(),
            new ClientOptions(),
            RotationFailedReason::UpstreamUnprotected,
        ];
        yield 'a certificate that is not verified' => [
            self::nodeBind(),
            self::protectedPrimary()->setSslValidateCert(false),
            RotationFailedReason::UpstreamUnprotected,
        ];
    }

    public function test_a_failed_change_sends_the_same_password_again_after_waiting(): void
    {
        $this->primaryAnswers(new OperationException('The primary is busy.'));
        $subject = $this->rotator();

        self::assertTrue($subject->rotateIfRequested());
        $this->assertFailedFor(RotationFailedReason::Error);

        $this->wait(NodePasswordRotator::RETRY_SECONDS - 1);
        self::assertFalse($subject->rotateIfRequested());
        self::assertCount(
            1,
            $this->sent,
        );

        $this->wait(1);
        self::assertTrue($subject->rotateIfRequested());
        self::assertCount(
            2,
            $this->sent,
        );
        self::assertSame(
            $this->sent[0],
            $this->sent[1],
        );
    }

    public function test_a_password_the_primary_already_took_is_not_sent_again(): void
    {
        $pending = $this->nonces->pending();
        $this->connections
            ->method('makeClient')
            ->willReturn($this->client);
        $this->connections
            ->method('connect')
            ->willReturnCallback(function () use ($pending): void {
                $this->nonces->promote($pending);
            });
        $this->client
            ->expects(self::never())
            ->method('sendAndReceive');
        $this->client
            ->expects(self::once())
            ->method('disconnect');

        self::assertTrue($this->rotator()->rotateIfRequested());
    }

    public function test_a_close_while_connecting_closes_that_connection_and_reports_no_failure(): void
    {
        $subject = $this->rotator();
        $this->connections
            ->method('makeClient')
            ->willReturn($this->client);
        $this->connections
            ->method('connect')
            ->willReturnCallback(static function () use ($subject): never {
                $subject->close();

                throw new ConnectionException('The connection was closed.');
            });
        $this->client
            ->expects(self::once())
            ->method('close');

        $subject->rotateIfRequested();

        self::assertSame(
            [],
            $this->eventLog->events(),
        );
    }

    public function test_a_close_before_there_is_a_connection_opens_none(): void
    {
        $subject = $this->rotator();
        $this->connections
            ->method('makeClient')
            ->willReturn($this->client);
        $this->connections
            ->expects(self::never())
            ->method('connect');
        $subject->close();

        $subject->rotateIfRequested();

        self::assertSame(
            [],
            $this->eventLog->events(),
        );
    }

    private function rotator(
        ?BindRequest $bind = null,
        ?ClientOptions $primary = null,
        ?Entry $stored = null,
    ): NodePasswordRotator {
        $entries = $this->createMock(ReadEntryInterface::class);
        $entries->method('find')
            ->willReturn($stored ?? NodeFixture::askedToRotate());

        return new NodePasswordRotator(
            new RotationRequest(
                $entries,
                NodeFixture::ownNode(),
            ),
            RotatableBind::from(
                $bind ?? self::nodeBind(),
                NodeFixture::ownNode(),
            ),
            new UpstreamProtection(new ConsumerConfig($primary ?? self::protectedPrimary())),
            $this->nonces,
            $this->connections,
            $this->clock,
            new EventLogger(
                $this->eventLog,
                EventLogPolicy::default(),
            ),
        );
    }

    /**
     * Fails the first change when given a failure, and accepts every other one.
     */
    private function primaryAnswers(?OperationException $failure = null): void
    {
        $this->connections
            ->method('makeClient')
            ->willReturn($this->client);
        $this->client
            ->method('sendAndReceive')
            ->willReturnCallback(function (PasswordModifyRequest $request) use (&$failure): LdapMessageResponse {
                $this->sent[] = $request->getNewPassword();
                $thrown = $failure;
                $failure = null;

                if ($thrown !== null) {
                    throw $thrown;
                }

                return $this->createMock(LdapMessageResponse::class);
            });
    }

    private function wait(int $seconds): void
    {
        $this->clock->setTo($this->clock
            ->now()
            ->modify("+{$seconds} seconds"));
    }

    private function assertFailedFor(RotationFailedReason $reason): void
    {
        self::assertSame(
            [$reason->value],
            $this->eventLog->valuesOf(
                ServerEvent::ReplicaRotationFailed,
                EventContext::REASON,
            ),
        );
    }

    private static function nodeBind(): BindRequest
    {
        return Operations::bind(
            'cn=edge1,' . ConfigDn::Nodes->value,
            self::CONFIGURED,
        );
    }

    private static function protectedPrimary(): ClientOptions
    {
        return (new ClientOptions())->setUseSsl(true);
    }
}

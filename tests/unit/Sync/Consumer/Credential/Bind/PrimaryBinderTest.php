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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Credential\Bind;

use Closure;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\DerivedNodeSecret;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\PrimaryBinder;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\RotatableBind;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonces;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonceStore;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ScramOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class PrimaryBinderTest extends TestCase
{
    use ServerContainerTrait;

    private const CONFIGURED = 'a-replica-secret-long-enough-for-a-node';

    private NodeNonceStore $nonces;

    private LdapClient&MockObject $client;

    private RecordingLogger $eventLog;

    /**
     * @var list<string>
     */
    private array $tried = [];

    private PrimaryBinder $subject;

    protected function setUp(): void
    {
        $this->nonces = $this->fromContainer(NodeNonceStore::class);
        $this->client = $this->createMock(LdapClient::class);
        $this->eventLog = new RecordingLogger();
        $bind = Operations::bind(
            'cn=edge1,' . ConfigDn::Nodes->value,
            self::CONFIGURED,
        );
        $this->subject = new PrimaryBinder(
            $bind,
            RotatableBind::from(
                $bind,
                NodeFixture::ownNode(),
            ),
            $this->nonces,
            new EventLogger(
                $this->eventLog,
                EventLogPolicy::default(),
            ),
        );
    }

    public function test_the_current_password_is_tried_first(): void
    {
        $current = $this->rotated();
        $this->nonces->pending();
        $this->accepting(self::derived($current));

        $this->subject->bind($this->client);

        self::assertSame(
            [self::derived($current)],
            $this->tried,
        );
    }

    public function test_a_pending_password_the_primary_accepts_becomes_current(): void
    {
        $current = $this->rotated();
        $pending = $this->nonces->pending();
        $this->accepting(self::derived($pending));

        $this->subject->bind($this->client);

        self::assertSame(
            [
                self::derived($current),
                self::derived($pending),
            ],
            $this->tried,
        );
        self::assertEquals(
            new NodeNonces($pending),
            $this->nonces->read(),
        );
        self::assertSame(
            [ServerEvent::ReplicaPasswordRotated->value],
            $this->eventLog->events(),
        );
    }

    public function test_a_mechanism_the_client_selects_is_not_kept_in_the_configured_bind(): void
    {
        $configured = Operations::bindSasl(new ScramOptions());
        $this->client
            ->method('sendAndReceive')
            ->willReturnCallback(function (SaslBindRequest $bind): LdapMessageResponse {
                $bind->setMechanism(MechanismName::SCRAM_SHA256->value);

                return $this->createMock(LdapMessageResponse::class);
            });

        (new PrimaryBinder(
            $configured,
            null,
            $this->nonces,
            new EventLogger(null),
        ))->bind($this->client);

        self::assertSame(
            '',
            $configured->getMechanism(),
        );
    }

    public function test_the_configured_password_is_tried_last_and_keeps_what_is_held(): void
    {
        $current = $this->rotated();
        $pending = $this->nonces->pending();
        $this->accepting(self::CONFIGURED);

        $this->subject->bind($this->client);

        self::assertSame(
            [
                self::derived($current),
                self::derived($pending),
                self::CONFIGURED,
            ],
            $this->tried,
        );
        self::assertEquals(
            new NodeNonces(
                $current,
                $pending,
            ),
            $this->nonces->read(),
        );
    }

    #[DataProvider('otherFailureProvider')]
    public function test_only_a_refused_password_moves_on_to_the_next(BindException $failure): void
    {
        $this->rotated();
        $this->answering(static fn(): BindException => $failure);

        $this->assertBindFails($failure->getCode());

        self::assertCount(
            1,
            $this->tried,
        );
        self::assertSame(
            [],
            $this->eventLog->events(),
        );
    }

    /**
     * @return iterable<string, array{BindException}>
     */
    public static function otherFailureProvider(): iterable
    {
        yield 'another result code' => [BindException::answered(
            'The server is busy.',
            ResultCode::BUSY,
            '',
        )];
        yield 'a refusal no server answered' => [new BindException(
            'The client refused the bind.',
            ResultCode::INVALID_CREDENTIALS,
        )];
    }

    public function test_a_password_another_task_changed_meanwhile_is_tried(): void
    {
        $changed = null;
        $this->answering(function (string $password) use (&$changed): ?BindException {
            if ($changed !== null && $password === self::derived($changed)) {
                return null;
            }
            $changed ??= $this->rotated();

            return self::refused();
        });

        $this->subject->bind($this->client);

        self::assertCount(
            2,
            $this->tried,
        );
    }

    public function test_a_replica_refused_every_password_is_reported_once(): void
    {
        $this->rotated();
        $this->answering(static fn(): BindException => self::refused());

        $this->assertBindFails(ResultCode::INVALID_CREDENTIALS);

        self::assertCount(
            2,
            $this->tried,
        );
        self::assertSame(
            [ServerEvent::ReplicaCredentialsRefused->value],
            $this->eventLog->events(),
        );
    }

    private function rotated(): string
    {
        $nonce = $this->nonces->pending();
        $this->nonces->promote($nonce);

        return $nonce;
    }

    private function accepting(string $accepted): void
    {
        $this->answering(static fn(string $password): ?BindException => $password === $accepted
            ? null
            : self::refused());
    }

    /**
     * @param Closure(string): ?BindException $answer
     */
    private function answering(Closure $answer): void
    {
        $this->client
            ->method('sendAndReceive')
            ->willReturnCallback(function (SimpleBindRequest $bind) use ($answer): LdapMessageResponse {
                $this->tried[] = $bind->getPassword();
                $refusal = $answer($bind->getPassword());

                if ($refusal !== null) {
                    throw $refusal;
                }

                return $this->createMock(LdapMessageResponse::class);
            });
    }

    private function assertBindFails(int $code): void
    {
        try {
            $this->subject->bind($this->client);
            self::fail('Expected the bind to fail.');
        } catch (BindException $e) {
            self::assertSame(
                $code,
                $e->getCode(),
            );
        }
    }

    private static function derived(string $nonce): string
    {
        return DerivedNodeSecret::from(
            self::CONFIGURED,
            $nonce,
        );
    }

    private static function refused(): BindException
    {
        return BindException::answered(
            'Invalid credentials.',
            ResultCode::INVALID_CREDENTIALS,
            '',
        );
    }
}

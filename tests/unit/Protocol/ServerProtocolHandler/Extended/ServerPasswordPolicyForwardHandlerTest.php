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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended;

use DateTimeImmutable;
use DateTimeZone;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerPasswordPolicyForwardHandler;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialAdmissionInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Write\Command\ComputeUpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement\ForwardAcknowledgementInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateMerger;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class ServerPasswordPolicyForwardHandlerTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const DN = 'cn=user,dc=foo,dc=bar';

    private const UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const POSITION = 'the journal position';

    private InMemoryStorage $storage;

    private ReadBackendInterface&MockObject $backend;

    private WriteHandlerInterface&MockObject $writes;

    private ServerPasswordPolicyForwardHandler $subject;

    private ResponseStream $lastStream;

    private AccessControlInterface&MockObject $accessControl;

    private ForwardedStateRecorder $recorder;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $this->writes = $this->createMock(WriteHandlerInterface::class);
        $this->accessControl = $this->createMock(AccessControlInterface::class);
        $this->recorder = new ForwardedStateRecorder(
            $this->writes,
            $this->fromContainer(
                ForwardedStateMerger::class,
                [ClockInterface::class => FrozenClock::fromString(self::NOW)],
            ),
            $this->accessControl,
            $this->fromContainer(
                AccountStateEvaluator::class,
                [ClockInterface::class => FrozenClock::fromString(self::NOW)],
            ),
            new AccountChangeReporter(new EventLogger(null)),
        );
        $this->subject = new ServerPasswordPolicyForwardHandler(
            $this->storage,
            $this->resolverWith(new PasswordPolicy(
                expiration: new PasswordExpirationRules(graceAuthnLimit: 2),
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            )),
            $this->accessControl,
            $this->recorder,
            NamingContextRegistry::forServer(),
            FrozenClock::fromString(self::NOW),
            $this->acknowledgement(),
        );
    }

    public function test_a_merged_forward_is_acknowledged_with_the_journal_position(): void
    {
        $target = $this->storeTarget(['cn' => ['user']]);

        $this->captureComputedChanges(
            $this->failureForward(),
            $target,
        );

        self::assertSame(
            self::POSITION,
            $this->acknowledgedPosition($this->lastStream),
        );
    }

    public function test_a_forward_the_entry_already_holds_is_acknowledged_with_the_journal_position(): void
    {
        $target = $this->storeTarget([
            'cn' => ['user'],
            'pwdFailureTime' => ['20260520115900Z'],
        ]);

        $changes = $this->captureComputedChanges(
            $this->failureForward(),
            $target,
        );

        self::assertSame(
            [[], self::POSITION],
            [
                $changes,
                $this->acknowledgedPosition($this->lastStream),
            ],
        );
    }

    public function test_a_server_keeping_no_journal_acknowledges_without_a_position(): void
    {
        $this->storeTarget(['cn' => ['user']]);
        $subject = new ServerPasswordPolicyForwardHandler(
            $this->storage,
            $this->resolverWith(null),
            $this->accessControl,
            $this->recorder,
            NamingContextRegistry::forServer(),
        );

        $stream = $subject->handleRequest(
            $this->messageFor($this->failureForward()),
            self::replica(),
        );

        self::assertNull($this->acknowledgedPosition($stream));
    }

    public function test_a_forward_whose_dn_another_entry_took_is_acknowledged_without_a_position(): void
    {
        $this->storeTarget(['cn' => ['user']]);

        $this->captureComputedChanges(
            $this->failureForward(),
            Entry::fromArray(
                self::DN,
                [
                    'cn' => ['user'],
                    'entryUUID' => ['bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'],
                ],
            ),
        );

        self::assertNull($this->acknowledgedPosition($this->lastStream));
    }

    public function test_a_forward_for_an_entry_no_policy_governs_is_acknowledged_with_the_journal_position(): void
    {
        $this->storeTarget(['cn' => ['user']]);
        $subject = new ServerPasswordPolicyForwardHandler(
            $this->storage,
            $this->resolverWith(null),
            $this->accessControl,
            $this->recorder,
            NamingContextRegistry::forServer(),
            FrozenClock::fromString(self::NOW),
            $this->acknowledgement(),
        );

        $stream = $subject->handleRequest(
            $this->messageFor($this->failureForward()),
            self::replica(),
        );

        self::assertSame(
            self::POSITION,
            $this->acknowledgedPosition($stream),
        );
    }

    public function test_a_forward_for_an_entry_this_server_does_not_hold_is_acknowledged_without_a_position(): void
    {
        $stream = $this->subject->handleRequest(
            $this->messageFor($this->failureForward()),
            self::replica(),
        );

        self::assertNull($this->acknowledgedPosition($stream));
    }

    public function test_a_forward_for_a_server_owned_entry_is_acknowledged_without_a_position(): void
    {
        $this->storage->store(Entry::fromArray(
            'cn=server,cn=config',
            [
                'cn' => ['server'],
                'entryUUID' => [self::UUID],
            ],
        ));

        $stream = $this->subject->handleRequest(
            $this->messageFor($this->failureForward()),
            self::replica(),
        );

        self::assertNull($this->acknowledgedPosition($stream));
    }

    public function test_it_unions_forwarded_grace_logins_into_the_entry(): void
    {
        $target = $this->storeTarget(['cn' => ['user']]);

        $changes = $this->captureComputedChanges(
            new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [],
                null,
                null,
                [GeneralizedTime::parse('20260520115900.250000Z')],
            ),
            $target,
        );

        self::assertSame(
            ['pwdGraceUseTime' => ['20260520115900.250000Z']],
            array_merge(...array_map(
                static fn(Change $change): array => [
                    $change->getAttribute()->getName() => $change->getAttribute()->getValues(),
                ],
                $changes,
            )),
        );
    }

    public function test_it_refuses_a_grace_login_from_the_future(): void
    {
        $this->writes
            ->expects(self::never())
            ->method('handle');
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->handleRequest(
            $this->messageFor(new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [],
                null,
                null,
                [GeneralizedTime::parse('20260520130000Z')],
            )),
            self::replica(),
        );
    }

    public function test_it_unions_forwarded_failures_via_an_atomic_update(): void
    {
        $time = new DateTimeImmutable(
            '2026-05-20 11:59:00',
            new DateTimeZone('UTC'),
        );
        $target = $this->storeTarget(['cn' => ['user']]);

        $changes = $this->captureComputedChanges(
            new ForwardPasswordPolicyStateRequest(self::UUID, [$time]),
            $target,
        );

        self::assertCount(
            1,
            [...$this->lastStream->messages],
        );
        self::assertSame(
            'pwdFailureTime',
            $changes[0]->getAttribute()->getName(),
        );
        self::assertSame(
            ['20260520115900.000000Z'],
            $changes[0]->getAttribute()->getValues(),
        );
    }

    public function test_a_forwarded_state_is_written_without_restamping_the_modify_metadata(): void
    {
        $this->storeTarget(['cn' => ['user']]);
        $this->writes
            ->expects(self::once())
            ->method('handle')
            ->with(
                self::isInstanceOf(ComputeUpdateCommand::class),
                self::callback(static fn(WriteContext $context): bool => $context->keepsModifyMetadata()),
            );

        $stream = $this->subject->handleRequest(
            $this->messageFor(new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [new DateTimeImmutable(
                    '2026-05-20 11:59:00',
                    new DateTimeZone('UTC'),
                )],
            )),
            self::replica(),
        );

        self::assertCount(
            1,
            [...$stream->messages],
        );
    }

    public function test_a_forwarded_success_clears_the_superseded_failures(): void
    {
        $success = new DateTimeImmutable(
            '2026-05-20 12:00:00',
            new DateTimeZone('UTC'),
        );
        $target = $this->storeTarget([
            'cn' => ['user'],
            'pwdFailureTime' => ['20260520115000Z'],
        ]);

        $changes = $this->captureComputedChanges(
            new ForwardPasswordPolicyStateRequest(self::UUID, [], $success),
            $target,
        );

        self::assertSame(
            'pwdFailureTime',
            $changes[0]->getAttribute()->getName(),
        );
        self::assertSame(
            [],
            $changes[0]->getAttribute()->getValues(),
        );
    }

    public function test_it_still_acks_and_does_not_write_when_no_policy_applies(): void
    {
        $this->storeTarget(['cn' => ['user']]);
        $this->writes
            ->expects(self::never())
            ->method('handle');

        // A resolver with no source at all, so nothing governs the target.
        $subject = new ServerPasswordPolicyForwardHandler(
            $this->storage,
            $this->resolverWith(null),
            $this->accessControl,
            $this->recorder,
            NamingContextRegistry::forServer(),
        );

        $stream = $subject->handleRequest(
            $this->messageFor(new ForwardPasswordPolicyStateRequest(self::UUID, [
                new DateTimeImmutable('2026-05-20 11:59:00', new DateTimeZone('UTC')),
            ])),
            self::replica(),
        );

        self::assertCount(
            1,
            [...$stream->messages],
        );
    }

    public function test_it_still_acks_and_does_not_write_when_no_entry_holds_the_uuid(): void
    {
        $this->writes
            ->expects(self::never())
            ->method('handle');

        $stream = $this->subject->handleRequest(
            $this->messageFor(new ForwardPasswordPolicyStateRequest(self::UUID, [
                new DateTimeImmutable('2026-05-20 11:59:00', new DateTimeZone('UTC')),
            ])),
            self::replica(),
        );

        self::assertCount(
            1,
            [...$stream->messages],
        );
    }

    public function test_it_still_acks_and_never_touches_a_server_owned_entry(): void
    {
        $this->storage->store(Entry::fromArray(
            'cn=server,cn=config',
            [
                'cn' => ['server'],
                'entryUUID' => [self::UUID],
            ],
        ));
        $this->writes
            ->expects(self::never())
            ->method('handle');
        $this->accessControl
            ->expects(self::never())
            ->method('authorizeAttribute');

        $stream = $this->subject->handleRequest(
            $this->messageFor(new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [new DateTimeImmutable(
                    '2026-05-20 11:59:00',
                    new DateTimeZone('UTC'),
                )],
            )),
            self::replica(),
        );

        $messages = [...$stream->messages];

        self::assertCount(
            1,
            $messages,
        );
        self::assertInstanceOf(
            LdapMessageResponse::class,
            $messages[0],
        );
        $response = $messages[0]->getResponse();

        self::assertInstanceOf(
            LdapResult::class,
            $response,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $response->getResultCode(),
        );
    }

    public function test_it_returns_no_changes_when_the_entry_uuid_no_longer_matches(): void
    {
        $this->storeTarget(['cn' => ['user']]);

        // The entry the write lock re-reads carries a different UUID: the DN was re-occupied since the resolve.
        $changes = $this->captureComputedChanges(
            new ForwardPasswordPolicyStateRequest(self::UUID, [
                new DateTimeImmutable('2026-05-20 11:59:00', new DateTimeZone('UTC')),
            ]),
            Entry::fromArray(self::DN, [
                'cn' => ['user'],
                'entryUUID' => ['bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'],
            ]),
        );

        self::assertSame(
            [],
            $changes,
        );
    }

    public function test_a_forward_observed_under_a_password_the_locked_entry_has_replaced_writes_nothing(): void
    {
        $this->storeTarget(['cn' => ['user']]);

        $changes = $this->captureComputedChanges(
            new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [new DateTimeImmutable(
                    '2026-05-20 11:59:00',
                    new DateTimeZone('UTC'),
                )],
                new DateTimeImmutable(
                    '2026-05-20 11:59:30',
                    new DateTimeZone('UTC'),
                ),
                new DateTimeImmutable(
                    '2026-05-19 00:00:00',
                    new DateTimeZone('UTC'),
                ),
            ),
            Entry::fromArray(
                self::DN,
                [
                    'cn' => ['user'],
                    'entryUUID' => [self::UUID],
                    'pwdChangedTime' => ['20260520115945.250000Z'],
                ],
            ),
        );

        self::assertSame(
            [],
            $changes,
        );
        self::assertCount(
            1,
            [...$this->lastStream->messages],
        );
    }

    public function test_a_forward_observed_under_the_password_the_locked_entry_holds_is_applied(): void
    {
        $this->storeTarget(['cn' => ['user']]);

        $changes = $this->captureComputedChanges(
            new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [new DateTimeImmutable(
                    '2026-05-20 11:59:00',
                    new DateTimeZone('UTC'),
                )],
                null,
                GeneralizedTime::parse('20260520115945.250000Z'),
            ),
            Entry::fromArray(
                self::DN,
                [
                    'cn' => ['user'],
                    'entryUUID' => [self::UUID],
                    'pwdChangedTime' => ['20260520115945.250000Z'],
                ],
            ),
        );

        self::assertSame(
            'pwdFailureTime',
            ($changes[0] ?? null)?->getAttribute()->getName(),
        );
    }

    /**
     * The grant to forward says nothing about which entries, so each attribute is authorized at the target DN.
     */
    public function test_it_authorizes_every_changed_attribute_against_the_target_dn(): void
    {
        $seen = [];
        $this->accessControl
            ->method('authorizeAttribute')
            ->willReturnCallback(function (
                TokenInterface $token,
                Dn $dn,
                string $attribute,
                AttributeAccess $access,
            ) use (&$seen): void {
                $seen[] = $dn->toString() . '/' . $attribute . '/' . $access->name;
            });
        $target = $this->storeTarget(['cn' => ['user']]);

        $this->captureComputedChanges(
            new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [new DateTimeImmutable('2026-05-20 11:59:00', new DateTimeZone('UTC'))],
            ),
            $target,
        );

        self::assertSame(
            [
                self::DN . '/pwdFailureTime/Modify',
                self::DN . '/pwdFailureTime/Modify',
            ],
            $seen,
        );
    }

    public function test_a_denied_attribute_stops_the_forwarded_write(): void
    {
        $this->accessControl
            ->method('authorizeAttribute')
            ->willReturnCallback(static function (
                TokenInterface $token,
                Dn $dn,
                string $attribute,
            ): void {
                if ($attribute === PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME) {
                    throw new OperationException(
                        'Access denied.',
                        ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                    );
                }
            });
        $target = $this->storeTarget(['cn' => ['user']]);

        $compute = null;
        $this->writes
            ->method('handle')
            ->with(self::callback(function (ComputeUpdateCommand $command) use (&$compute): bool {
                $compute = $command->compute;

                return true;
            }));

        $this->subject->handleRequest(
            $this->messageFor(new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [
                    new DateTimeImmutable(
                        '2026-05-20 11:57:00',
                        new DateTimeZone('UTC'),
                    ),
                    new DateTimeImmutable(
                        '2026-05-20 11:58:00',
                        new DateTimeZone('UTC'),
                    ),
                    new DateTimeImmutable(
                        '2026-05-20 11:59:00',
                        new DateTimeZone('UTC'),
                    ),
                ],
            )),
            self::replica(),
        );

        self::assertNotNull($compute);
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $compute($target);
    }

    /**
     * @return iterable<string, array{array<string, list<string>>, ?PasswordPolicy}>
     */
    public static function forwardsThatWriteNothing(): iterable
    {
        $policy = new PasswordPolicy(lockout: new PasswordLockoutRules(
            enabled: true,
            maxFailure: 3,
        ));

        yield 'a password the entry has since replaced' => [
            [
                'cn' => ['user'],
                'pwdChangedTime' => ['20260520115945.250000Z'],
            ],
            $policy,
        ];
        yield 'a permanent lock' => [
            [
                'cn' => ['user'],
                'pwdAccountLockedTime' => [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
            ],
            $policy,
        ];
        yield 'no governing policy' => [
            ['cn' => ['user']],
            null,
        ];
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('forwardsThatWriteNothing')]
    public function test_a_caller_who_may_not_forward_for_the_entry_is_refused_however_the_entry_stands(
        array $attributes,
        ?PasswordPolicy $policy,
    ): void {
        $this->accessControl
            ->method('authorizeAttribute')
            ->willThrowException(new OperationException(
                'Access denied.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ));
        $target = $this->storeTarget($attributes);
        $this->writes
            ->method('handle')
            ->willReturnCallback(static function (ComputeUpdateCommand $command) use ($target): void {
                ($command->compute)($target);
            });
        $subject = new ServerPasswordPolicyForwardHandler(
            $this->storage,
            $this->resolverWith($policy),
            $this->accessControl,
            $this->recorder,
            NamingContextRegistry::forServer(),
            FrozenClock::fromString(self::NOW),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject->handleRequest(
            $this->messageFor(new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [new DateTimeImmutable(
                    '2026-05-20 11:59:00',
                    new DateTimeZone('UTC'),
                )],
            )),
            self::replica(),
        );
    }

    public function test_a_forward_for_an_entry_whose_policy_cannot_be_read_is_refused_with_other(): void
    {
        $this->storeTarget([
            'cn' => ['user'],
            'freeDSxPasswordPolicy' => ['dc=foo,dc=bar'],
        ]);
        $this->backend
            ->method('get')
            ->willReturn(Entry::fromArray(
                'dc=foo,dc=bar',
                ['objectClass' => ['domain']],
            ));
        $this->writes
            ->expects(self::never())
            ->method('handle');
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::OTHER);

        $this->subject->handleRequest(
            $this->messageFor(new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [new DateTimeImmutable(self::NOW)],
            )),
            self::replica(),
        );
    }

    public function test_a_forward_for_an_account_the_nodes_policy_refuses_is_acknowledged_without_a_write(): void
    {
        $this->storeTarget(['cn' => ['user']]);
        $admission = $this->createStub(NodeCredentialAdmissionInterface::class);
        $admission
            ->method('admits')
            ->willReturn(false);
        $this->writes
            ->expects(self::never())
            ->method('handle');

        $stream = $this->subjectAdmitting($admission)->handleRequest(
            $this->messageFor($this->failureForward()),
            self::replica(),
        );

        self::assertNull($this->acknowledgedPosition($stream));
    }

    public function test_a_forward_whose_node_policy_cannot_be_decided_is_refused_as_unavailable(): void
    {
        $this->storeTarget(['cn' => ['user']]);
        $admission = $this->createStub(NodeCredentialAdmissionInterface::class);
        $admission
            ->method('admits')
            ->willThrowException(new OperationException(
                'The credential policy of the node could not be decided.',
                ResultCode::UNAVAILABLE,
            ));
        $this->writes
            ->expects(self::never())
            ->method('handle');
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->subjectAdmitting($admission)->handleRequest(
            $this->messageFor($this->failureForward()),
            self::replica(),
        );
    }

    public function test_it_refuses_a_time_from_the_future(): void
    {
        $this->writes
            ->expects(self::never())
            ->method('handle');
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->handleRequest(
            $this->messageFor(new ForwardPasswordPolicyStateRequest(self::UUID, [
                new DateTimeImmutable('2026-05-20 13:00:00', new DateTimeZone('UTC')),
            ])),
            self::replica(),
        );
    }

    public function test_it_rejects_a_request_of_the_wrong_type(): void
    {
        $this->writes
            ->expects(self::never())
            ->method('handle');
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::PROTOCOL_ERROR);

        $this->subject->handleRequest(
            $this->messageFor(new ExtendedRequest(ExtendedRequest::OID_PPOLICY_STATE_FORWARD)),
            self::replica(),
        );
    }

    #[DataProvider('nonReplicaProvider')]
    public function test_only_a_registered_read_only_node_may_forward(TokenInterface $token): void
    {
        $this->storeTarget(['cn' => ['user']]);
        $this->accessControl
            ->expects(self::never())
            ->method('authorizeAttribute');
        $this->writes
            ->expects(self::never())
            ->method('handle');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->handleRequest(
            $this->messageFor(new ForwardPasswordPolicyStateRequest(
                self::UUID,
                [new DateTimeImmutable(
                    '2026-05-20 11:59:00',
                    new DateTimeZone('UTC'),
                )],
            )),
            $token,
        );
    }

    /**
     * @return iterable<string, array{TokenInterface}>
     */
    public static function nonReplicaProvider(): iterable
    {
        yield 'an ordinary identity' => [BindToken::fromDn('cn=replica,dc=foo,dc=bar')];
        yield 'the manager' => [ManagerToken::of(BindToken::fromDn(ConfigDn::Manager->value))];
        yield 'a read-write node' => [NodeFixture::token(NodeFixture::entry(
            'main1',
            NodeRole::ReadWrite,
        ))];
        yield 'anonymous' => [new AnonToken()];
    }

    private static function replica(): NodeToken
    {
        return NodeFixture::token(NodeFixture::entry());
    }

    private function resolverWith(?PasswordPolicy $policy): PasswordPolicyResolver
    {
        return new PasswordPolicyResolver(
            $this->backend,
            new DefaultPolicySource(
                $this->createStub(ReadBackendInterface::class),
                $policy,
            ),
        );
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    private function storeTarget(array $attributes): Entry
    {
        $entry = Entry::fromArray(self::DN, $attributes + ['entryUUID' => [self::UUID]]);
        $this->storage->store($entry);

        return $entry;
    }

    /**
     * Drive handleRequest, capture the compute closure passed to the write command, and return its changes for the
     * given entry.
     *
     * @return list<Change>
     */
    private function captureComputedChanges(
        ForwardPasswordPolicyStateRequest $request,
        Entry $entry,
    ): array {
        $captured = [];

        $this->writes
            ->expects(self::once())
            ->method('handle')
            ->with(
                self::callback(function (ComputeUpdateCommand $command) use (&$captured, $entry): bool {
                    if ($command->dn->toString() !== self::DN) {
                        return false;
                    }

                    foreach (($command->compute)($entry) as $change) {
                        $captured[] = $change;
                    }

                    return true;
                }),
                self::isInstanceOf(WriteContext::class),
            );

        $this->lastStream = $this->subject->handleRequest(
            $this->messageFor($request),
            self::replica(),
        );

        return $captured;
    }

    private function subjectAdmitting(NodeCredentialAdmissionInterface $admission): ServerPasswordPolicyForwardHandler
    {
        return new ServerPasswordPolicyForwardHandler(
            $this->storage,
            $this->resolverWith(new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            ))),
            $this->accessControl,
            $this->recorder,
            NamingContextRegistry::forServer(),
            FrozenClock::fromString(self::NOW),
            $this->acknowledgement(),
            $admission,
        );
    }

    private function acknowledgement(): ForwardAcknowledgementInterface
    {
        $acknowledgement = $this->createStub(ForwardAcknowledgementInterface::class);
        $acknowledgement
            ->method('position')
            ->willReturn(self::POSITION);

        return $acknowledgement;
    }

    private function failureForward(): ForwardPasswordPolicyStateRequest
    {
        return new ForwardPasswordPolicyStateRequest(
            self::UUID,
            [new DateTimeImmutable(
                '2026-05-20 11:59:00',
                new DateTimeZone('UTC'),
            )],
        );
    }

    private function acknowledgedPosition(ResponseStream $stream): ?string
    {
        $message = [...$stream->messages][0] ?? null;
        self::assertInstanceOf(
            LdapMessageResponse::class,
            $message,
        );
        $response = $message->getResponse();
        self::assertInstanceOf(
            ExtendedResponse::class,
            $response,
        );

        return $response->getValue();
    }

    private function messageFor(ExtendedRequest $request): LdapMessageRequest
    {
        return new LdapMessageRequest(
            1,
            $request,
        );
    }
}

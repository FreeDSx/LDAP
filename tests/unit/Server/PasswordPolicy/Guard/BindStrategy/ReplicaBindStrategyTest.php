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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy;

use DateTimeImmutable;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindOutcomeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\ReplicaBindStrategy;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyBindGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateMerger;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\PrimaryPosition;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordState;
use FreeDSx\Ldap\Server\PasswordPolicy\UniquePolicyTimeFactory;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

final class ReplicaBindStrategyTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const DN = 'cn=foo,dc=example,dc=com';

    private const UUID = '6c5d4e3f-2a1b-4c0d-9e8f-7a6b5c4d3e2f';

    private const OTHER_UUID = '8a7b6c5d-4e3f-4a2b-9c1d-0e9f8a7b6c5d';

    private const MOVED_DN = 'cn=moved,dc=example,dc=com';

    private const PASSWORD_ONE = '20260101000000.250000Z';

    private const PASSWORD_TWO = '20260102000000.500000Z';

    private const PASSWORD_FRESH = '20260520110000.500000Z';

    private const CREATED = '20260101000000Z';

    private const GRACE_ONE = '20260519120000.250000Z';

    private const GRACE_TWO = '20260519130000.250000Z';

    private ReplicaPasswordStateStoreInterface $store;

    private ReadBackendInterface&MockObject $backend;

    private PasswordPolicyContext $context;

    private RecordingSleeper $sleeper;

    private RecordingLogger $logger;

    private FrozenClock $clock;

    private BindFailureRecorder $failureRecorder;

    private BindSuccessRecorder $successRecorder;

    private AccountStateEvaluator $accountStates;

    private ForwardedStateMerger $merger;

    private ReplicaBindStrategy $strategy;

    private PasswordPolicyBindGuard $subject;

    protected function setUp(): void
    {
        // Both resolve from the memoised container, so the state store shares the storage holding the subject.
        $this->fromContainer(WriteEntryInterface::class)
            ->store(new Entry(
                new Dn(self::DN),
                new Attribute('cn', 'foo'),
                new Attribute('entryUUID', self::UUID),
            ));
        $this->store = $this->fromContainer(ReplicaPasswordStateStoreInterface::class);
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $this->context = new PasswordPolicyContext();
        $this->sleeper = new RecordingSleeper();
        $this->logger = new RecordingLogger();
        $this->clock = FrozenClock::fromString(self::NOW);

        // These options are not read-only, so the replica's stamping is pinned rather than left to the container.
        $replicaStamping = [
            ClockInterface::class => $this->clock,
            UniquePolicyTimeFactory::class => UniquePolicyTimeFactory::atClock($this->clock),
        ];
        $this->failureRecorder = $this->fromContainer(
            BindFailureRecorder::class,
            $replicaStamping,
        );
        $this->successRecorder = $this->fromContainer(
            BindSuccessRecorder::class,
            $replicaStamping,
        );
        $this->accountStates = $this->fromContainer(
            AccountStateEvaluator::class,
            [ClockInterface::class => $this->clock],
        );
        $this->merger = $this->fromContainer(
            ForwardedStateMerger::class,
            [ClockInterface::class => $this->clock],
        );
        $this->strategy = $this->strategyWith(
            $this->store,
            $this->backend,
        );
        $this->subject = $this->guardOver($this->strategy);
    }

    public function test_a_failure_whose_merge_was_rolled_back_with_an_earlier_attempt_reports_no_lock(): void
    {
        $store = $this->createMock(ReplicaPasswordStateStoreInterface::class);
        $store
            ->method('atomicMutate')
            ->willReturnCallback(static function (
                string $uuid,
                ?DateTimeImmutable $version,
                callable $merge,
            ): bool {
                $merge(ReplicaPasswordState::empty());

                return false;
            });

        $this->guardOver($this->strategyWith(
            $store,
            $this->backend,
        ))->recordFailure($this->attempt(
            new UserPasswordState(),
            $this->lockoutPolicy(1),
        ));

        self::assertNull($this->context->getOutcome());
        self::assertSame(
            [],
            $this->logger->events(),
        );
    }

    public function test_a_local_lockout_is_logged_with_failures_as_its_reason(): void
    {
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $this->lockoutPolicy(1),
        ));

        self::assertSame(
            ['failures'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountLocked,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_lapsed_local_lockout_a_success_clears_is_logged_as_expired(): void
    {
        $this->lockLocallyAt($this->secondsAgo(7200));

        $this->subject->recordSuccess($this->attempt(
            new UserPasswordState(),
            $this->timedLockoutPolicy(),
        ));

        self::assertSame(
            ['expired'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountUnlocked,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_local_lockout_still_in_force_a_success_ends_is_logged_as_ended_by_success(): void
    {
        $this->lockLocallyAt($this->secondsAgo(60));

        $this->subject->recordSuccess($this->attempt(
            new UserPasswordState(),
            $this->timedLockoutPolicy(),
        ));

        self::assertSame(
            ['success'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountUnlocked,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_local_lockout_outranks_the_entrys_own_refusal(): void
    {
        $policy = $this->idleLockoutPolicy();
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $policy,
        ));
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $policy,
        ));

        self::assertSame(
            AccountState::LockedOut,
            $this->strategy->accountState($this->attempt(
                new UserPasswordState(expiration: new ExpirationState(lastSuccess: $this->secondsAgo(7200))),
                $policy,
            )),
        );
    }

    public function test_an_entry_disable_outranks_a_local_lockout(): void
    {
        $policy = $this->idleLockoutPolicy();
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $policy,
        ));
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $policy,
        ));

        self::assertSame(
            AccountState::Disabled,
            $this->strategy->accountState($this->attempt(
                new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
                $policy,
            )),
        );
    }

    public function test_local_failures_accumulate_and_lock_with_the_primary_never_writing(): void
    {
        $policy = $this->lockoutPolicy(2);

        $this->subject->recordFailure($this->attempt(new UserPasswordState(), $policy));
        $this->subject->recordFailure($this->attempt(new UserPasswordState(), $policy));

        self::assertTrue(
            $this->localState()->lockout->isLocked(),
            'The replica must lock locally once pwdMaxFailure is reached.',
        );

        try {
            $this->subject->preBind($this->attempt(new UserPasswordState(), $policy));
            self::fail('A locally locked account must be denied even with a clean replicated entry.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }

        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $this->context->getOutcome()?->errorCode,
        );
    }

    public function test_a_forwarded_local_lock_holds_when_an_entry_written_before_the_primary_had_it_arrives_late(): void
    {
        $policy = $this->lockoutPolicy(2);
        $held = $this->entryWithFailures();
        $this->serveHeld($held);
        $this->subject->recordFailure($this->attempt(
            UserPasswordState::fromEntry($held),
            $policy,
        ));
        $this->subject->recordFailure($this->attempt(
            UserPasswordState::fromEntry($held),
            $policy,
        ));
        $this->store->markForwarded(
            self::UUID,
            $this->store->listUnforwarded()[0]->sequence,
            new PrimaryPosition(
                'primary',
                'generation',
                5,
            ),
        );
        $held = $this->entryWithFailures($this->localState()->lockout->failureTimes[0]);

        $this->store->discardIfSuperseded(
            self::UUID,
            UserPasswordState::fromEntry($held),
            $policy->lockout,
        );

        $this->expectException(OperationException::class);

        $this->subject->preBind($this->attempt(
            UserPasswordState::fromEntry($held),
            $policy,
        ));
    }

    public function test_preBind_denies_a_replicated_entry_lock_with_no_local_state(): void
    {
        $this->expectException(OperationException::class);

        $this->subject->preBind($this->attempt(
            new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
        ));
    }

    public function test_preBind_denies_when_the_entry_locked_after_the_caller_read_it(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(new Entry(
                new Dn(self::DN),
                new Attribute(
                    'entryUUID',
                    self::UUID,
                ),
                new Attribute(
                    'pwdAccountLockedTime',
                    '20260520120000Z',
                ),
            ));

        $this->expectException(OperationException::class);

        $this->subject->preBind($this->attempt(new UserPasswordState()));
    }

    public function test_preBind_allows_when_neither_the_local_state_nor_the_entry_locks(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(new Entry(
                new Dn(self::DN),
                new Attribute(
                    'entryUUID',
                    self::UUID,
                ),
            ));

        $this->expectNotToPerformAssertions();

        $this->subject->preBind($this->attempt(new UserPasswordState()));
    }

    public function test_preBind_ignores_a_local_lock_recorded_against_a_password_the_entry_has_since_replaced(): void
    {
        $held = $this->entryWithPassword(self::PASSWORD_ONE);
        $this->serveHeld($held);
        $policy = $this->lockoutPolicy(2);
        $before = new UserPasswordState(
            expiration: new ExpirationState(changedAt: GeneralizedTime::parse(self::PASSWORD_ONE)),
        );

        $this->subject->recordFailure($this->attempt(
            $before,
            $policy,
        ));
        $this->subject->recordFailure($this->attempt(
            $before,
            $policy,
        ));
        self::assertTrue($this->localState()->lockout->isLocked());
        $held = $this->entryWithPassword(self::PASSWORD_TWO);

        $this->subject->preBind($this->attempt(
            $before,
            $policy,
        ));
    }

    public function test_preBind_refuses_an_account_idle_by_the_entry_with_no_success_of_its_own(): void
    {
        $held = $this->entryWithPassword(self::PASSWORD_ONE);
        $this->serveHeld($held);

        $this->expectException(OperationException::class);

        $this->subject->preBind($this->attempt(
            UserPasswordState::fromEntry($held),
            $this->idlePolicy(),
        ));
    }

    public function test_preBind_counts_a_success_this_replica_recorded_toward_idleness(): void
    {
        $held = $this->entryWithPassword(self::PASSWORD_ONE);
        $this->serveHeld($held);
        $state = UserPasswordState::fromEntry($held);
        $this->subject->recordSuccess($this->attempt(
            $state,
            $this->idlePolicy(),
        ));

        $this->expectNotToPerformAssertions();

        $this->subject->preBind($this->attempt(
            $state,
            $this->idlePolicy(),
        ));
    }

    public function test_preBind_refuses_an_account_idle_since_its_creation_with_no_bind_or_change(): void
    {
        $held = $this->entryCreatedAt(self::CREATED);
        $this->serveHeld($held);

        $this->expectException(OperationException::class);

        $this->subject->preBind($this->attempt(
            UserPasswordState::fromEntry($held),
            $this->idlePolicy(),
        ));
    }

    public function test_preBind_counts_a_success_this_replica_recorded_against_an_account_idle_since_its_creation(): void
    {
        $held = $this->entryCreatedAt(self::CREATED);
        $this->serveHeld($held);
        $state = UserPasswordState::fromEntry($held);
        $this->subject->recordSuccess($this->attempt(
            $state,
            $this->idlePolicy(),
        ));

        $this->expectNotToPerformAssertions();

        $this->subject->preBind($this->attempt(
            $state,
            $this->idlePolicy(),
        ));
    }

    public function test_preBind_ignores_a_success_recorded_against_a_password_the_entry_has_since_replaced(): void
    {
        $held = $this->entryWithPassword(self::PASSWORD_ONE);
        $this->serveHeld($held);
        $this->subject->recordSuccess($this->attempt(
            UserPasswordState::fromEntry($held),
            $this->idlePolicy(),
        ));
        $held = $this->entryWithPassword(self::PASSWORD_TWO);

        $this->expectException(OperationException::class);

        $this->subject->preBind($this->attempt(
            UserPasswordState::fromEntry($held),
            $this->idlePolicy(),
        ));
    }

    public function test_a_success_whose_write_was_dropped_still_refuses_an_expired_password(): void
    {
        $held = $this->entryWithPassword(self::PASSWORD_TWO);
        $this->serveHeld($held);
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: GeneralizedTime::parse(self::PASSWORD_TWO)),
            ),
            $this->lockoutPolicy(3),
        ));
        $held = $this->entryWithPassword(self::PASSWORD_ONE);

        try {
            $this->subject->recordSuccess($this->attempt(
                new UserPasswordState(
                    expiration: new ExpirationState(changedAt: GeneralizedTime::parse(self::PASSWORD_ONE)),
                ),
                new PasswordPolicy(expiration: new PasswordExpirationRules(
                    maxAge: 86400,
                    graceAuthnLimit: 0,
                )),
            ));
            self::fail('An expired password must be refused even when its state is not stored.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }

        self::assertTrue($this->store->load(self::UUID)->isRecordedAgainst(GeneralizedTime::parse(self::PASSWORD_TWO)));
    }

    public function test_a_failure_whose_write_was_dropped_reports_no_lock(): void
    {
        $held = $this->entryWithPassword(self::PASSWORD_TWO);
        $this->serveHeld($held);
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: GeneralizedTime::parse(self::PASSWORD_TWO)),
            ),
            $this->lockoutPolicy(3),
        ));
        $held = $this->entryWithPassword(self::PASSWORD_ONE);

        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: GeneralizedTime::parse(self::PASSWORD_ONE)),
            ),
            $this->lockoutPolicy(1),
        ));

        self::assertNull($this->context->getOutcome());
        self::assertFalse($this->localState()->lockout->isLocked());
    }

    public function test_a_failure_is_not_recorded_against_another_entry_now_at_the_dn(): void
    {
        $storage = $this->fromContainer(WriteEntryInterface::class);
        $storage->remove(new Dn(self::DN));
        $storage->store(new Entry(
            new Dn(self::MOVED_DN),
            new Attribute(
                'cn',
                'moved',
            ),
            new Attribute(
                'entryUUID',
                self::UUID,
            ),
            new Attribute(
                'pwdChangedTime',
                self::PASSWORD_ONE,
            ),
        ));
        $storage->store(new Entry(
            new Dn(self::DN),
            new Attribute(
                'cn',
                'foo',
            ),
            new Attribute(
                'entryUUID',
                self::OTHER_UUID,
            ),
            new Attribute(
                'pwdChangedTime',
                self::PASSWORD_TWO,
            ),
        ));

        $this->storedEntryGuard()->recordFailure($this->attempt(
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: GeneralizedTime::parse(self::PASSWORD_ONE)),
            ),
            $this->lockoutPolicy(3),
        ));

        self::assertTrue($this->store->load(self::UUID)->isRecordedAgainst(GeneralizedTime::parse(self::PASSWORD_ONE)));
    }

    public function test_a_failure_whose_write_was_dropped_still_delays_the_bind(): void
    {
        $held = $this->entryWithPassword(self::PASSWORD_TWO);
        $this->serveHeld($held);
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: GeneralizedTime::parse(self::PASSWORD_TWO)),
            ),
            $this->lockoutPolicy(3),
        ));
        $held = $this->entryWithPassword(self::PASSWORD_ONE);

        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: GeneralizedTime::parse(self::PASSWORD_ONE)),
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
                minDelay: 2,
                maxDelay: 8,
            )),
        ));

        self::assertSame(
            [
                0.0,
                2.0,
            ],
            $this->sleeper->durations,
        );
        self::assertTrue($this->store->load(self::UUID)->isRecordedAgainst(GeneralizedTime::parse(self::PASSWORD_TWO)));
    }

    public function test_a_failure_whose_write_was_dropped_counts_the_entrys_failures_toward_the_delay(): void
    {
        $held = $this->entryWithPassword(self::PASSWORD_TWO);
        $this->serveHeld($held);
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: GeneralizedTime::parse(self::PASSWORD_TWO)),
            ),
            $this->lockoutPolicy(5),
        ));
        $held = $this->failedEntry()->set(
            'pwdChangedTime',
            self::PASSWORD_ONE,
        );

        $this->subject->recordFailure($this->attempt(
            UserPasswordState::fromEntry($held),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 5,
                minDelay: 2,
                maxDelay: 16,
            )),
        ));

        self::assertSame(
            [
                0.0,
                8.0,
            ],
            $this->sleeper->durations,
        );
        self::assertTrue($this->store->load(self::UUID)->isRecordedAgainst(GeneralizedTime::parse(self::PASSWORD_TWO)));
    }

    public function test_a_failure_is_recorded_against_the_version_the_stored_entry_holds(): void
    {
        $this->fromContainer(WriteEntryInterface::class)
            ->store(new Entry(
                new Dn(self::DN),
                new Attribute(
                    'cn',
                    'foo',
                ),
                new Attribute(
                    'entryUUID',
                    self::UUID,
                ),
                new Attribute(
                    'pwdChangedTime',
                    self::PASSWORD_TWO,
                ),
            ));

        $this->storedEntryGuard()->recordFailure($this->attempt(
            new UserPasswordState(),
            $this->lockoutPolicy(3),
        ));

        self::assertTrue($this->store->load(self::UUID)->isRecordedAgainst(GeneralizedTime::parse(self::PASSWORD_TWO)));
    }

    public function test_a_failure_is_recorded_against_the_password_the_entry_holds_now(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->entryWithPassword(self::PASSWORD_TWO));

        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: GeneralizedTime::parse(self::PASSWORD_ONE)),
            ),
            $this->lockoutPolicy(3),
        ));

        self::assertTrue($this->store->load(self::UUID)->isRecordedAgainst(GeneralizedTime::parse(self::PASSWORD_TWO)));
    }

    public function test_failure_is_persisted_to_the_local_store(): void
    {
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $this->lockoutPolicy(3),
        ));

        self::assertFalse(
            $this->store->load(self::UUID)->isEmpty(),
            'A replica-observed failure must be recorded to the local store.',
        );
    }

    public function test_success_clears_local_failures_and_stamps_last_success(): void
    {
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $this->lockoutPolicy(3),
        ));

        $this->subject->recordSuccess($this->attempt(new UserPasswordState()));

        $local = $this->localState();
        self::assertSame(
            [],
            $local->lockout->failureTimes,
        );
        self::assertNotNull($local->expiration->lastSuccess);
    }

    public function test_a_success_stores_nothing_while_the_entry_holds_a_recent_one(): void
    {
        $held = new Entry(
            new Dn(self::DN),
            new Attribute(
                'entryUUID',
                self::UUID,
            ),
            new Attribute(
                'pwdLastSuccess',
                GeneralizedTime::formatWithFraction($this->clock->now()->modify('-30 seconds')),
            ),
        );
        $this->serveHeld($held);

        $this->subject->recordSuccess($this->attempt(UserPasswordState::fromEntry($held)));

        self::assertTrue($this->store->load(self::UUID)->isEmpty());
    }

    public function test_a_success_stamps_its_own_while_the_entry_holds_a_lapsed_lock_beside_a_recent_one(): void
    {
        $held = $this->entryWithFailures()
            ->set(
                'pwdAccountLockedTime',
                GeneralizedTime::formatWithFraction($this->secondsAgo(35)),
            )
            ->set(
                'pwdLastSuccess',
                GeneralizedTime::formatWithFraction($this->secondsAgo(45)),
            );
        $this->serveHeld($held);

        $this->subject->recordSuccess($this->attempt(
            UserPasswordState::fromEntry($held),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 30,
                maxFailure: 3,
            )),
        ));

        self::assertEquals(
            $this->clock->now(),
            $this->localState()->expiration->lastSuccess,
        );
    }

    public function test_a_success_stamps_its_own_while_the_entry_holds_failures_beside_a_recent_one(): void
    {
        $held = $this->entryWithFailures(
            $this->secondsAgo(40),
            $this->secondsAgo(35),
        )->set(
            'pwdLastSuccess',
            GeneralizedTime::formatWithFraction($this->secondsAgo(30)),
        );
        $this->serveHeld($held);

        $this->subject->recordSuccess($this->attempt(
            UserPasswordState::fromEntry($held),
            $this->lockoutPolicy(3),
        ));

        self::assertEquals(
            $this->clock->now(),
            $this->localState()->expiration->lastSuccess,
        );
    }

    public function test_below_threshold_failure_does_not_lock(): void
    {
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $this->lockoutPolicy(3),
        ));

        self::assertFalse($this->localState()->lockout->isLocked());
        self::assertNull($this->context->getOutcome());
    }

    public function test_the_entrys_failures_count_toward_the_lock_on_a_replica(): void
    {
        $held = $this->failedEntry();
        $this->serveHeld($held);

        $this->subject->recordFailure($this->attempt(
            UserPasswordState::fromEntry($held),
            $this->lockoutPolicy(3),
        ));

        self::assertTrue($this->localState()->lockout->isLocked());
    }

    public function test_the_entrys_failures_count_toward_the_failed_bind_delay_on_a_replica(): void
    {
        $held = $this->failedEntry();
        $this->serveHeld($held);

        $this->subject->recordFailure($this->attempt(
            UserPasswordState::fromEntry($held),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 5,
                minDelay: 2,
                maxDelay: 16,
            )),
        ));

        self::assertSame(
            [8.0],
            $this->sleeper->durations,
        );
    }

    public function test_failures_count_from_the_entry_as_read_when_the_bind_is_recorded(): void
    {
        $held = $this->entryWithFailures(
            $this->secondsAgo(20),
            $this->secondsAgo(10),
        );
        $this->serveHeld($held);

        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $this->lockoutPolicy(3),
        ));

        self::assertTrue($this->localState()->lockout->isLocked());
    }

    public function test_a_replica_row_keeps_its_own_failures_and_not_the_entrys(): void
    {
        $held = $this->entryWithFailures();
        $this->serveHeld($held);
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $this->lockoutPolicy(5),
        ));
        $own = $this->localState()->lockout->failureTimes[0];
        $held = $this->entryWithFailures(
            $this->secondsAgo(20),
            $own,
        );

        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            $this->lockoutPolicy(5),
        ));

        self::assertEquals(
            [
                $own,
                $own->modify('+1 microsecond'),
            ],
            $this->localState()->lockout->failureTimes,
        );
    }

    public function test_a_replica_behind_the_entrys_newest_failure_stamps_its_own_at_its_clock(): void
    {
        $held = $this->entryWithFailures($this->secondsAhead(5));
        $this->serveHeld($held);

        $this->subject->recordFailure($this->attempt(
            UserPasswordState::fromEntry($held),
            $this->lockoutPolicy(5),
        ));

        self::assertEquals(
            [new DateTimeImmutable(self::NOW)],
            $this->localState()->lockout->failureTimes,
        );
    }

    public function test_a_lapsed_entry_lock_restarts_the_count_on_a_replica(): void
    {
        $held = $this->entryWithFailures(
            $this->secondsAgo(130),
            $this->secondsAgo(125),
        )->set(
            'pwdAccountLockedTime',
            GeneralizedTime::formatWithFraction($this->secondsAgo(120)),
        );
        $this->serveHeld($held);
        $attempt = $this->attempt(
            UserPasswordState::fromEntry($held),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 60,
                maxFailure: 3,
            )),
        );

        $this->subject->recordFailure($attempt);
        $this->subject->recordFailure($attempt);
        self::assertFalse($this->localState()->lockout->isLocked());

        $this->subject->recordFailure($attempt);
        self::assertTrue($this->localState()->lockout->isLocked());
    }

    public function test_a_success_another_clock_stamped_ahead_leaves_the_lockout_on_a_replica_in_force(): void
    {
        $held = $this->entryWithFailures()->set(
            'pwdLastSuccess',
            GeneralizedTime::formatWithFraction($this->secondsAhead(30)),
        );
        $this->serveHeld($held);
        $attempt = $this->attempt(
            UserPasswordState::fromEntry($held),
            $this->lockoutPolicy(3),
        );

        $this->subject->recordFailure($attempt);
        $this->subject->recordFailure($attempt);
        $this->subject->recordFailure($attempt);

        self::assertTrue($this->localState()->lockout->isLocked());
    }

    public function test_a_success_elsewhere_the_replica_has_reached_clears_its_earlier_failures(): void
    {
        $held = $this->entryWithFailures();
        $this->serveHeld($held);
        $attempt = $this->attempt(
            UserPasswordState::fromEntry($held),
            $this->lockoutPolicy(3),
        );
        $this->subject->recordFailure($attempt);
        $this->subject->recordFailure($attempt);
        $this->clock->setTo($this->secondsAhead(10));
        $held = $this->entryWithFailures()->set(
            'pwdLastSuccess',
            GeneralizedTime::formatWithFraction($this->secondsAhead(10)),
        );

        $this->subject->recordFailure($attempt);

        self::assertFalse($this->localState()->lockout->isLocked());
    }

    public function test_a_success_on_a_replica_clears_the_entrys_earlier_failures(): void
    {
        $held = $this->failedEntry();
        $this->serveHeld($held);
        $this->subject->recordSuccess($this->attempt(UserPasswordState::fromEntry($held)));

        $this->subject->recordFailure($this->attempt(
            UserPasswordState::fromEntry($held),
            $this->lockoutPolicy(3),
        ));

        self::assertFalse($this->localState()->lockout->isLocked());
    }

    public function test_the_entrys_grace_logins_count_against_the_limit_on_a_replica(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->recordSuccess($this->attempt(
            $this->expiredState(
                GeneralizedTime::parse(self::GRACE_ONE),
                GeneralizedTime::parse(self::GRACE_TWO),
            ),
            $this->gracePolicy(),
        ));
    }

    public function test_the_entrys_and_the_local_grace_logins_together_reach_the_limit(): void
    {
        $this->subject->recordSuccess($this->attempt(
            $this->expiredState(),
            $this->gracePolicy(),
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->recordSuccess($this->attempt(
            $this->expiredState(GeneralizedTime::parse(self::GRACE_ONE)),
            $this->gracePolicy(),
        ));
    }

    public function test_a_grace_login_both_the_entry_and_the_local_state_hold_counts_once(): void
    {
        $this->subject->recordSuccess($this->attempt(
            $this->expiredState(),
            $this->gracePolicy(),
        ));

        $this->subject->recordSuccess($this->attempt(
            $this->expiredState(...$this->localState()->expiration->graceUseTimes),
            $this->gracePolicy(),
        ));

        self::assertSame(
            0,
            $this->context->getOutcome()?->graceRemaining,
        );
    }

    public function test_grace_logins_count_from_the_entry_as_read_when_the_bind_is_recorded(): void
    {
        $held = new Entry(
            new Dn(self::DN),
            new Attribute(
                'entryUUID',
                self::UUID,
            ),
            new Attribute(
                'pwdChangedTime',
                self::PASSWORD_ONE,
            ),
            new Attribute(
                'pwdGraceUseTime',
                self::GRACE_ONE,
                self::GRACE_TWO,
            ),
        );
        $this->serveHeld($held);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->recordSuccess($this->attempt(
            $this->expiredState(),
            $this->gracePolicy(),
        ));
    }

    public function test_a_replica_row_keeps_its_own_grace_logins_and_not_the_entrys(): void
    {
        $held = $this->entryWithPassword(self::PASSWORD_ONE)->set(
            'pwdGraceUseTime',
            self::GRACE_ONE,
        );
        $this->serveHeld($held);

        $this->subject->recordSuccess($this->attempt(
            UserPasswordState::fromEntry($held),
            $this->gracePolicy(),
        ));

        self::assertEquals(
            [new DateTimeImmutable(self::NOW)],
            $this->localState()->expiration->graceUseTimes,
        );
    }

    public function test_a_bind_is_decided_against_the_password_the_entry_holds_when_it_is_recorded(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->entryWithPassword(self::PASSWORD_FRESH));

        $this->subject->recordSuccess($this->attempt(
            $this->expiredState(
                GeneralizedTime::parse(self::GRACE_ONE),
                GeneralizedTime::parse(self::GRACE_TWO),
            ),
            $this->gracePolicy(),
        ));

        $local = $this->localState();
        self::assertNotNull($local->expiration->lastSuccess);
        self::assertSame(
            [],
            $local->expiration->graceUseTimes,
        );
    }

    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::sqlite();
    }

    private function strategyWith(
        ReplicaPasswordStateStoreInterface $store,
        ReadBackendInterface $backend,
    ): ReplicaBindStrategy {
        return new ReplicaBindStrategy(
            $this->accountStates,
            $this->merger,
            $store,
            $backend,
            $this->clock,
        );
    }

    /**
     * A guard whose strategy re-reads the subject from storage rather than from the mocked backend.
     */
    private function storedEntryGuard(): PasswordPolicyBindGuard
    {
        return $this->guardOver($this->strategyWith(
            $this->store,
            $this->fromContainer(ReadBackendInterface::class),
        ));
    }

    private function guardOver(ReplicaBindStrategy $strategy): PasswordPolicyBindGuard
    {
        $eventLogger = new EventLogger(
            $this->logger,
            EventLogPolicy::all(),
        );

        return new PasswordPolicyBindGuard(
            $this->failureRecorder,
            $this->successRecorder,
            $strategy,
            new BindOutcomeReporter(
                $this->context,
                $eventLogger,
                new AccountChangeReporter($eventLogger),
                reportAccountLock: true,
            ),
            $this->sleeper,
            $this->accountStates,
        );
    }

    /**
     * Serves whatever entry $held names when the strategy re-reads the subject.
     */
    private function serveHeld(Entry &$held): void
    {
        $this->backend
            ->method('get')
            ->willReturnCallback(static function () use (&$held): Entry {
                return $held;
            });
    }

    private function entryWithPassword(string $changedTime): Entry
    {
        return new Entry(
            new Dn(self::DN),
            new Attribute(
                'entryUUID',
                self::UUID,
            ),
            new Attribute(
                'pwdChangedTime',
                $changedTime,
            ),
        );
    }

    private function localState(): UserPasswordState
    {
        return $this->store
            ->load(self::UUID)
            ->toUserPasswordState(new Dn(self::DN));
    }

    private function attempt(
        UserPasswordState $state,
        PasswordPolicy $policy = new PasswordPolicy(),
    ): PasswordBindAttempt {
        return new PasswordBindAttempt(
            name: 'foo',
            dn: new Dn(self::DN),
            uuid: self::UUID,
            state: $state,
            policy: $policy,
        );
    }

    private function expiredState(DateTimeImmutable ...$graceLogins): UserPasswordState
    {
        return new UserPasswordState(
            expiration: new ExpirationState(
                changedAt: GeneralizedTime::parse(self::PASSWORD_ONE),
                graceUseTimes: array_values($graceLogins),
            ),
        );
    }

    private function entryCreatedAt(string $createTimestamp): Entry
    {
        return new Entry(
            new Dn(self::DN),
            new Attribute(
                'entryUUID',
                self::UUID,
            ),
            new Attribute(
                'createTimestamp',
                $createTimestamp,
            ),
        );
    }

    private function entryWithFailures(DateTimeImmutable ...$failures): Entry
    {
        return new Entry(
            new Dn(self::DN),
            new Attribute(
                'entryUUID',
                self::UUID,
            ),
            new Attribute(
                'pwdFailureTime',
                ...array_map(
                    GeneralizedTime::formatWithFraction(...),
                    $failures,
                ),
            ),
        );
    }

    private function failedEntry(): Entry
    {
        return $this->entryWithFailures(
            $this->secondsAgo(20),
            $this->secondsAgo(10),
        );
    }

    private function secondsAgo(int $seconds): DateTimeImmutable
    {
        return (new DateTimeImmutable(self::NOW))->modify("-$seconds seconds");
    }

    private function secondsAhead(int $seconds): DateTimeImmutable
    {
        return (new DateTimeImmutable(self::NOW))->modify("+$seconds seconds");
    }

    private function gracePolicy(): PasswordPolicy
    {
        return new PasswordPolicy(expiration: new PasswordExpirationRules(
            maxAge: 86400,
            graceAuthnLimit: 2,
        ));
    }

    private function idleLockoutPolicy(): PasswordPolicy
    {
        return new PasswordPolicy(
            expiration: new PasswordExpirationRules(maxIdle: 3600),
            lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            ),
        );
    }

    private function lockLocallyAt(DateTimeImmutable $lockedAt): void
    {
        $this->store->atomicMutate(
            self::UUID,
            null,
            static fn(): OperationalChanges => OperationalChanges::of(Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                GeneralizedTime::formatWithFraction($lockedAt),
            )),
        );
    }

    private function timedLockoutPolicy(): PasswordPolicy
    {
        return new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 3600,
            ),
        );
    }

    /**
     * Idle after a day, which a password changed months before the frozen clock is without a recent success.
     */
    private function idlePolicy(): PasswordPolicy
    {
        return new PasswordPolicy(
            expiration: new PasswordExpirationRules(maxIdle: 86400),
        );
    }

    /**
     * @param int<0, max> $maxFailure
     */
    private function lockoutPolicy(int $maxFailure): PasswordPolicy
    {
        return new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: $maxFailure,
            ),
        );
    }
}

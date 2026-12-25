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

namespace Tests\Integration\FreeDSx\Ldap\Security;

use DateInterval;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NoCredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\PasswordAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\PasswordPolicyAwareAuthenticator;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\StorageReadBackend;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindOutcomeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\EntryBindStrategy;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyBindGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\Subentry\GoverningSubentryResolver;
use FreeDSx\Ldap\Server\Subentry\SubtreeSpecificationEvaluator;
use FreeDSx\Socket\Socket;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\FixedPasswordStorageSelector;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

/**
 * In-process integration of the real bind-enforcement stack against a writable backend.
 */
final class PasswordPolicyBindEnforcementTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const PEOPLE_USER_DN = 'cn=user,ou=people,dc=foo,dc=bar';

    private const PASSWORD = '12345';

    private const UNPARSABLE_SPECIFICATION = '{ nonsense "ou=people" }';

    private FrozenClock $clock;

    private StorageReadBackend $backend;

    private PasswordPolicyContext $context;

    private RecordingLogger $logger;

    private RecordingSleeper $sleeper;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->context = new PasswordPolicyContext();
        $this->logger = new RecordingLogger();
        $this->sleeper = new RecordingSleeper();
    }

    /**
     * A name that resolves to nothing must not be measurably faster to refuse than one that exists.
     */
    public function test_an_unknown_identity_still_incurs_the_anti_guessing_delay(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                    minDelay: 2,
                    maxDelay: 8,
                ),
            ),
        );

        $this->attemptBind(
            $authenticator,
            'wrong',
            'cn=nobody,dc=foo,dc=bar',
        );

        self::assertSame(
            [2.0],
            $this->sleeper->durations,
        );
    }

    public function test_the_standard_policy_delays_repeated_failures_alike_for_an_account_and_an_unknown_name(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            PasswordPolicy::standard(),
        );
        $delays = [];

        foreach ([self::USER_DN, 'cn=nobody,dc=foo,dc=bar'] as $dn) {
            $this->sleeper->durations = [];
            for ($attempt = 0; $attempt < 3; $attempt++) {
                $this->attemptBind(
                    $authenticator,
                    'wrong',
                    $dn,
                );
            }
            $delays[] = $this->sleeper->durations;
        }

        self::assertSame(
            [
                [2.0, 2.0, 2.0],
                [2.0, 2.0, 2.0],
            ],
            $delays,
        );
    }

    public function test_failed_binds_stop_accumulating_once_the_recorded_limit_is_reached(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(lockout: new PasswordLockoutRules()),
        );

        for ($attempt = 0; $attempt < 20; $attempt++) {
            $this->attemptBind(
                $authenticator,
                'wrong',
            );
        }

        self::assertCount(
            16,
            $this->storedValues(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
        );
    }

    public function test_a_policy_may_ask_for_fewer_recorded_failures(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(maxRecordedFailure: 4),
            ),
        );

        for ($attempt = 0; $attempt < 20; $attempt++) {
            $this->attemptBind(
                $authenticator,
                'wrong',
            );
        }

        self::assertCount(
            4,
            $this->storedValues(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
        );
    }

    public function test_repeated_failures_lock_the_account(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 2,
                ),
            ),
        );

        $this->attemptBind(
            $authenticator,
            'wrong',
        );
        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertNotNull(
            $this->storedValue(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            'Account should be locked after reaching pwdMaxFailure.',
        );

        try {
            $authenticator->authenticate(
                self::USER_DN,
                self::PASSWORD,
            );
            self::fail('A locked account must reject even a correct password.');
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
        $this->assertEventRecorded(ServerEvent::PasswordPolicyAccountLocked);
        $this->assertRefusedAs(AccountState::LockedOut);
    }

    public function test_repeated_failures_lock_an_account_whose_entry_breaks_a_waivable_schema_rule(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(['uidNumber' => ['1000']]),
            $this->lockoutAfter(2),
        );

        $this->attemptBind(
            $authenticator,
            'wrong',
        );
        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertNotNull($this->storedValue(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME));
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyStateNotRecorded);
    }

    public function test_a_disabled_account_is_refused_and_logged_as_disabled_and_not_as_a_lock(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => '000001010000Z',
            ]),
            new PasswordPolicy(),
        );

        $this->attemptBind(
            $authenticator,
            self::PASSWORD,
        );

        self::assertTrue($this->context->getOutcome()?->denied);
        $this->assertRefusedAs(AccountState::Disabled);
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyAccountLocked);
    }

    public function test_a_refused_bind_is_logged_with_its_name_as_the_subject_and_its_entry_as_the_target(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => '000001010000Z',
            ]),
            new PasswordPolicy(),
        );

        $this->attemptBind(
            $authenticator,
            self::PASSWORD,
        );

        self::assertSame(
            [
                [[EventContext::USERNAME => self::USER_DN]],
                [[EventContext::DN => self::USER_DN]],
            ],
            [
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyBindRefused,
                    EventContext::SUBJECT,
                ),
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyBindRefused,
                    EventContext::TARGET,
                ),
            ],
        );
    }

    public function test_a_lock_is_stored_at_the_failure_that_trips_it(): void
    {
        $this->clock->setTo(GeneralizedTime::parse('20260520120000.123456Z'));
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 2,
                ),
            ),
        );

        $this->attemptBind(
            $authenticator,
            'wrong',
        );
        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertSame(
            [
                '20260520120000.123456Z',
                '20260520120000.123457Z',
            ],
            $this->storedValues(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
        );
        self::assertSame(
            '20260520120000.123457Z',
            $this->storedValue(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
        );
    }

    public function test_lockout_retriggers_after_duration_elapses(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => $this->minutesAgo(120),
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME => [
                    $this->minutesAgo(121),
                    $this->minutesAgo(120),
                ],
            ]),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                    maxFailure: 2,
                ),
            ),
        );

        // The duration has elapsed, so a failed bind is attempted and the stale lock is cleared rather than persisting.
        $this->attemptBind(
            $authenticator,
            'wrong',
        );
        self::assertNull(
            $this->storedValue(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            'An elapsed lock must be cleared on the next failed bind, not left stale.',
        );

        // Fresh failures must be able to lock the account again.
        $this->attemptBind(
            $authenticator,
            'wrong',
        );
        self::assertNotNull(
            $this->storedValue(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            'Reaching pwdMaxFailure again after an elapsed lock must re-lock the account.',
        );
    }

    public function test_elapsed_lockout_unlocks_on_success(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => $this->minutesAgo(120),
            ]),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertNull(
            $this->storedValue(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            'A successful bind past the lockout duration should clear the lock.',
        );
        self::assertSame(
            ['expired'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountUnlocked,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_lockout_failed_binds_begin_is_logged_with_failures_as_its_reason(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            $this->lockoutAfter(2),
        );

        $this->attemptBind(
            $authenticator,
            'wrong',
        );
        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertSame(
            [
                ['failures'],
                [[EventContext::DN => self::USER_DN]],
                [[EventContext::USERNAME => self::USER_DN]],
            ],
            [
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountLocked,
                    EventContext::REASON,
                ),
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountLocked,
                    EventContext::TARGET,
                ),
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountLocked,
                    EventContext::SUBJECT,
                ),
            ],
        );
    }

    public function test_a_lapsed_lockout_a_failed_bind_clears_is_logged_as_expired(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => $this->minutesAgo(120)]),
            $this->lockoutAfter(3),
        );

        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyAccountUnlocked->value],
            $this->accountEvents(),
        );
        self::assertSame(
            ['expired'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountUnlocked,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_lapsed_lockout_a_failed_bind_replaces_is_logged_as_a_lockout_alone(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => $this->minutesAgo(120)]),
            $this->lockoutAfter(1),
        );

        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyAccountLocked->value],
            $this->accountEvents(),
        );
    }

    public function test_a_lockout_whose_write_was_refused_is_not_logged(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->userWhoseWritesAreRefused(),
            $this->lockoutAfter(1),
        );

        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertSame(
            [],
            $this->accountEvents(),
        );
        $this->assertEventRecorded(ServerEvent::PasswordPolicyStateNotRecorded);
    }

    public function test_an_account_locks_once_its_failures_outnumber_the_values_an_attribute_may_hold(): void
    {
        $maxValues = 16;
        $this->serverOptions()->getInitialSettings()->setEntryLimits(
            new EntryLimitSettings(maxAttributeValues: $maxValues),
        );
        $authenticator = $this->authenticatorFor(
            $this->user([PasswordPolicyOid::NAME_PWD_FAILURE_TIME => array_map(
                $this->minutesAgo(...),
                range(
                    1,
                    $maxValues,
                ),
            )]),
            $this->lockoutAfter($maxValues + 1),
        );

        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyAccountLocked->value],
            $this->accountEvents(),
        );
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyStateNotRecorded);
    }

    public function test_bind_within_expiry_warning_returns_seconds_remaining(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(50),
            ]),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    expireWarning: 1200,
                ),
            ),
        );

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            600,
            $this->context->getOutcome()?->timeBeforeExpiration,
        );
    }

    public function test_expired_password_within_grace_warns_and_records_use(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(120),
            ]),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    graceAuthnLimit: 3,
                ),
            ),
        );

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            2,
            $this->context->getOutcome()?->graceRemaining,
        );
        self::assertNotNull($this->storedValue(PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME));
        $this->assertEventRecorded(ServerEvent::PasswordPolicyGraceLogin);
    }

    public function test_expired_password_beyond_grace_is_denied(): void
    {
        $exhausted = [
            $this->minutesAgo(30),
            $this->minutesAgo(20),
            $this->minutesAgo(10),
        ];
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(120),
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME => $exhausted,
            ]),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    graceAuthnLimit: 3,
                ),
            ),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        try {
            $authenticator->authenticate(
                self::USER_DN,
                self::PASSWORD,
            );
        } finally {
            self::assertSame(
                PwdPolicyError::PASSWORD_EXPIRED,
                $this->context->getOutcome()?->errorCode,
            );
        }
    }

    public function test_grace_login_within_grace_expiry_window_is_allowed(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                // Expired ten minutes ago (maxAge 60m), still inside the 30m grace-expiry window.
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(70),
            ]),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    graceAuthnLimit: 3,
                    graceExpiry: 1800,
                ),
            ),
        );

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            2,
            $this->context->getOutcome()?->graceRemaining,
        );
        self::assertNotNull($this->storedValue(PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME));
    }

    public function test_grace_login_past_grace_expiry_window_is_denied(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                // Expired sixty minutes ago, beyond the 30m grace-expiry window, despite grace remaining by count.
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(120),
            ]),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    graceAuthnLimit: 3,
                    graceExpiry: 1800,
                ),
            ),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        try {
            $authenticator->authenticate(
                self::USER_DN,
                self::PASSWORD,
            );
        } finally {
            self::assertSame(
                PwdPolicyError::PASSWORD_EXPIRED,
                $this->context->getOutcome()?->errorCode,
            );
        }
    }

    public function test_idle_account_beyond_pwd_max_idle_is_locked(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS => $this->minutesAgo(120),
            ]),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        try {
            $authenticator->authenticate(
                self::USER_DN,
                self::PASSWORD,
            );
        } finally {
            self::assertSame(
                PwdPolicyError::ACCOUNT_LOCKED,
                $this->context->getOutcome()?->errorCode,
            );
            $this->assertRefusedAs(AccountState::Idle);
            $this->assertNoEventRecorded(ServerEvent::PasswordPolicyAccountLocked);
        }
    }

    /**
     * draft-behera-11 §7.1 counts idleness from pwdLastSuccess, so a password change does not refresh it.
     */
    public function test_a_recent_password_change_does_not_recover_an_idle_locked_account(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS => $this->minutesAgo(120),
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(1),
            ]),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        try {
            $authenticator->authenticate(
                self::USER_DN,
                self::PASSWORD,
            );
        } finally {
            self::assertSame(
                PwdPolicyError::ACCOUNT_LOCKED,
                $this->context->getOutcome()?->errorCode,
            );
        }
    }

    /**
     * §7.1 falls back to pwdChangedTime only when no successful bind has been recorded.
     */
    public function test_idle_falls_back_to_the_change_time_when_no_bind_was_recorded(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(1),
            ]),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertNull($this->context->getOutcome()?->errorCode);
    }

    public function test_successful_bind_records_last_success_to_the_microsecond(): void
    {
        $this->clock->setTo(GeneralizedTime::parse('20260520120000.123456Z'));
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(),
        );

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            '20260520120000.123456Z',
            $this->storedValue(PasswordPolicyOid::NAME_PWD_LAST_SUCCESS),
        );
    }

    public function test_a_success_within_the_default_precision_leaves_the_stored_last_success(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(),
        );
        $stamps = [];

        foreach (['20260520120000.000000Z', '20260520120059.000000Z', '20260520120100.000000Z'] as $at) {
            $this->clock->setTo(GeneralizedTime::parse($at));
            $authenticator->authenticate(
                self::USER_DN,
                self::PASSWORD,
            );
            $stamps[] = $this->storedValue(PasswordPolicyOid::NAME_PWD_LAST_SUCCESS);
        }

        self::assertSame(
            [
                '20260520120000.000000Z',
                '20260520120000.000000Z',
                '20260520120100.000000Z',
            ],
            $stamps,
        );
    }

    public function test_a_success_clearing_a_failure_stamps_within_the_precision(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            )),
        );
        $this->clock->setTo(GeneralizedTime::parse('20260520120000.000000Z'));
        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );
        $this->clock->setTo(GeneralizedTime::parse('20260520120010.000000Z'));
        $this->attemptBind(
            $authenticator,
            'wrong',
        );
        $this->clock->setTo(GeneralizedTime::parse('20260520120020.000000Z'));

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            ['20260520120020.000000Z', []],
            [
                $this->storedValue(PasswordPolicyOid::NAME_PWD_LAST_SUCCESS),
                $this->storedValues(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
            ],
        );
    }

    public function test_the_precision_is_capped_at_a_tenth_of_pwd_max_idle(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(expiration: new PasswordExpirationRules(maxIdle: 100)),
        );
        $this->clock->setTo(GeneralizedTime::parse('20260520120000.000000Z'));
        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );
        $this->clock->setTo(GeneralizedTime::parse('20260520120010.000000Z'));

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            '20260520120010.000000Z',
            $this->storedValue(PasswordPolicyOid::NAME_PWD_LAST_SUCCESS),
        );
    }

    public function test_bind_rejected_as_locked_before_password_start_time(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_START_TIME => $this->minutesFromNow(10),
            ]),
            new PasswordPolicy(),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        try {
            $authenticator->authenticate(
                self::USER_DN,
                self::PASSWORD,
            );
        } finally {
            self::assertSame(
                PwdPolicyError::ACCOUNT_LOCKED,
                $this->context->getOutcome()?->errorCode,
            );
            $this->assertRefusedAs(AccountState::NotYetValid);
            $this->assertNoEventRecorded(ServerEvent::PasswordPolicyAccountLocked);
        }
    }

    public function test_bind_rejected_as_locked_after_password_end_time(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_END_TIME => $this->minutesAgo(10),
            ]),
            new PasswordPolicy(),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        try {
            $authenticator->authenticate(
                self::USER_DN,
                self::PASSWORD,
            );
        } finally {
            self::assertSame(
                PwdPolicyError::ACCOUNT_LOCKED,
                $this->context->getOutcome()?->errorCode,
            );
            $this->assertRefusedAs(AccountState::NoLongerValid);
            $this->assertNoEventRecorded(ServerEvent::PasswordPolicyAccountLocked);
        }
    }

    public function test_a_bind_to_an_account_no_policy_governs_is_rejected_as_locked_after_its_end_time(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_END_TIME => $this->minutesAgo(10),
            ]),
            null,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        try {
            $authenticator->authenticate(
                self::USER_DN,
                self::PASSWORD,
            );
        } finally {
            self::assertSame(
                PwdPolicyError::ACCOUNT_LOCKED,
                $this->context->getOutcome()?->errorCode,
            );
            $this->assertRefusedAs(AccountState::NoLongerValid);
        }
    }

    public function test_a_bind_under_an_unparsable_specification_is_refused_as_a_wrong_password_is(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(),
            $this->subentry(
                'cn=policy,dc=foo,dc=bar',
                self::UNPARSABLE_SPECIFICATION,
            ),
        );
        $answers = [];

        foreach ([self::PASSWORD, 'wrong'] as $password) {
            try {
                $authenticator->authenticate(
                    self::USER_DN,
                    $password,
                );
            } catch (OperationException $e) {
                $answers[$password] = [
                    $e->getCode(),
                    $e->getMessage(),
                ];
            }
        }

        self::assertSame(
            [
                self::PASSWORD => [
                    ResultCode::INVALID_CREDENTIALS,
                    'Invalid credentials.',
                ],
                'wrong' => [
                    ResultCode::INVALID_CREDENTIALS,
                    'Invalid credentials.',
                ],
            ],
            $answers,
        );
        $this->assertEventRecorded(ServerEvent::PasswordPolicyUnreadable);
    }

    public function test_a_bind_refused_under_an_unparsable_specification_waits_as_an_unknown_name_does(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                    minDelay: 2,
                    maxDelay: 8,
                ),
            ),
            $this->subentry(
                'cn=policy,dc=foo,dc=bar',
                self::UNPARSABLE_SPECIFICATION,
            ),
        );

        $this->attemptBind(
            $authenticator,
            self::PASSWORD,
        );
        $this->attemptBind(
            $authenticator,
            'wrong',
        );
        $this->attemptBind(
            $authenticator,
            'wrong',
            'cn=nobody,dc=foo,dc=bar',
        );

        self::assertSame(
            [2.0, 2.0, 2.0],
            $this->sleeper->durations,
        );
    }

    public function test_an_unparsable_specification_stays_out_of_the_logged_trace(): void
    {
        $ignoreArgs = (string) ini_get('zend.exception_ignore_args');
        $paramMaxLen = (string) ini_get('zend.exception_string_param_max_len');
        ini_set(
            'zend.exception_ignore_args',
            '0',
        );
        ini_set(
            'zend.exception_string_param_max_len',
            '1000000',
        );
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(),
            $this->subentry(
                'cn=policy,dc=foo,dc=bar',
                self::UNPARSABLE_SPECIFICATION,
            ),
        );

        try {
            $this->attemptBind(
                $authenticator,
                self::PASSWORD,
            );
        } finally {
            ini_set(
                'zend.exception_ignore_args',
                $ignoreArgs,
            );
            ini_set(
                'zend.exception_string_param_max_len',
                $paramMaxLen,
            );
        }

        $logged = json_encode(
            $this->logger->records,
            JSON_THROW_ON_ERROR,
        );
        self::assertSame(
            [true, false],
            [
                str_contains(
                    $logged,
                    "'pwdPolicy'",
                ),
                str_contains(
                    $logged,
                    'nonsense',
                ),
            ],
        );
    }

    public function test_an_unparsable_subentry_holding_no_policy_does_not_refuse_a_bind(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(),
            $this->subentry(
                'cn=other,dc=foo,dc=bar',
                self::UNPARSABLE_SPECIFICATION,
                policy: false,
            ),
        );

        $token = $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            self::USER_DN,
            $token->getResolvedDn()->toString(),
        );
    }

    public function test_an_unparsable_outer_policy_does_not_refuse_a_bind_a_nearer_policy_governs(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(dn: self::PEOPLE_USER_DN),
            new PasswordPolicy(),
            $this->subentry(
                'cn=policy,dc=foo,dc=bar',
                self::UNPARSABLE_SPECIFICATION,
            ),
            Entry::fromArray(
                'ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => ['organizationalUnit'],
                    'ou' => ['people'],
                    'administrativeRole' => ['2.5.23.4'],
                ],
            ),
            $this->subentry(
                'cn=policy,ou=people,dc=foo,dc=bar',
                '{ }',
            ),
        );

        $token = $authenticator->authenticate(
            self::PEOPLE_USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            self::PEOPLE_USER_DN,
            $token->getResolvedDn()->toString(),
        );
    }

    public function test_an_unparsable_policy_beside_one_that_covers_the_user_refuses_the_bind(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(),
            $this->subentry(
                'cn=policy,dc=foo,dc=bar',
                '{ }',
            ),
            $this->subentry(
                'cn=broken,dc=foo,dc=bar',
                self::UNPARSABLE_SPECIFICATION,
            ),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );
    }

    public function test_a_policy_with_an_unreadable_setting_beside_a_readable_one_refuses_the_bind(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(),
            $this->subentry(
                'cn=policy,dc=foo,dc=bar',
                '{ }',
            ),
            $this->subentry(
                'cn=broken,dc=foo,dc=bar',
                '{ }',
                extra: ['pwdMaxFailure' => ['many']],
            ),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );
    }

    public function test_pwd_reset_surfaces_change_after_reset(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_RESET => 'TRUE',
            ]),
            new PasswordPolicy(
                change: new PasswordChangeRules(mustChange: true),
            ),
        );

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            PwdPolicyError::CHANGE_AFTER_RESET,
            $this->context->getOutcome()?->errorCode,
        );
        $this->assertEventRecorded(ServerEvent::PasswordPolicyMustChange);
    }

    /**
     * draft-behera-11 §7.2 needs both flags, so clearing pwdMustChange releases an entry still marked pwdReset.
     */
    public function test_pwd_reset_is_ignored_when_the_policy_does_not_require_a_change(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_RESET => 'TRUE',
            ]),
            new PasswordPolicy(),
        );

        $token = $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertFalse($token->mustChangePassword());
        self::assertNull($this->context->getOutcome()?->errorCode);
    }

    public function test_pwd_reset_marks_token_for_required_change(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user([
                PasswordPolicyOid::NAME_PWD_RESET => 'TRUE',
            ]),
            new PasswordPolicy(
                change: new PasswordChangeRules(mustChange: true),
            ),
        );

        $token = $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertTrue($token->mustChangePassword());
    }

    public function test_normal_bind_does_not_mark_token_for_required_change(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->user(),
            new PasswordPolicy(),
        );

        $token = $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertFalse($token->mustChangePassword());
    }

    public function test_an_entry_over_its_password_value_cap_still_binds_with_its_password(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->userHoldingTwoPasswords(),
            new PasswordPolicy(lockout: new PasswordLockoutRules()),
        );

        $token = $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            self::USER_DN,
            $token->getResolvedDn()->toString(),
        );
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyStateNotRecorded);
    }

    public function test_a_failed_bind_against_an_entry_over_its_password_value_cap_is_recorded(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->userHoldingTwoPasswords(),
            new PasswordPolicy(lockout: new PasswordLockoutRules()),
        );

        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertCount(
            1,
            $this->storedValues(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
        );
    }

    public function test_a_wrong_password_against_an_entry_over_its_password_value_cap_is_invalid_credentials(): void
    {
        $authenticator = $this->authenticatorFor(
            $this->userHoldingTwoPasswords(),
            new PasswordPolicy(lockout: new PasswordLockoutRules()),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $authenticator->authenticate(
            self::USER_DN,
            'wrong',
        );
    }

    public function test_an_unrecorded_bind_state_is_logged_with_its_connection(): void
    {
        $policy = new PasswordPolicy(lockout: new PasswordLockoutRules());
        $options = TestServerOptions::defaults()
            ->setLogger($this->logger)
            ->setInitialSettings((new InitialSettings())->setPasswordPolicy($policy));
        $authenticator = $this->containerFor(
            EntryFixture::inMemoryStorage(...$this->directoryHolding($this->userWhoseWritesAreRefused())),
            $options,
        )->forConnection(
            $this->createMock(Socket::class),
            new ConnectionContext(
                pid: 4242,
                connId: 7,
                remoteIp: '192.0.2.10',
            ),
        )->get(PasswordPolicyAwareAuthenticator::class);

        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertSame(
            [4242],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyStateNotRecorded,
                EventContext::PID,
            ),
        );
        self::assertSame(
            [7],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyStateNotRecorded,
                EventContext::CONN_ID,
            ),
        );
        self::assertSame(
            ['192.0.2.10'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyStateNotRecorded,
                EventContext::REMOTE_IP,
            ),
        );
    }

    public function test_a_replica_logs_the_local_lockout_failed_binds_begin(): void
    {
        $authenticator = $this->replicaAuthenticatorFor($this->lockoutAfter(1));

        $this->attemptBind(
            $authenticator,
            'wrong',
        );

        self::assertSame(
            ['failures'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountLocked,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_replica_logs_a_lapsed_local_lockout_a_good_bind_clears_as_expired(): void
    {
        $authenticator = $this->replicaAuthenticatorFor($this->lockoutAfter(1));
        $this->attemptBind(
            $authenticator,
            'wrong',
        );
        $this->clock->setTo($this->clock->now()->modify('+2 hours'));

        $authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            ['expired'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountUnlocked,
                EventContext::REASON,
            ),
        );
    }

    /**
     * A user holding an attribute description longer than the directory stores, which refuses every write.
     */
    private function userWhoseWritesAreRefused(): Entry
    {
        return $this->user([str_pad(
            'description;x-',
            Attribute::MAX_DESCRIPTION_LENGTH + 1,
            'o',
        ) => 'value']);
    }

    /**
     * An entry the userPassword schema cap of one value would refuse today, as one stored before the cap could be.
     */
    private function userHoldingTwoPasswords(): Entry
    {
        return Entry::fromArray(
            self::USER_DN,
            [
                'objectClass' => ['inetOrgPerson'],
                'cn' => ['user'],
                'sn' => ['User'],
                'userPassword' => [
                    self::PASSWORD,
                    'another-password',
                ],
            ],
        );
    }

    /**
     * @param array<string, string|list<string>> $extra
     */
    private function user(
        array $extra = [],
        string $dn = self::USER_DN,
    ): Entry {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => ['inetOrgPerson'],
                'cn' => ['user'],
                'sn' => ['User'],
                'userPassword' => [self::PASSWORD],
            ] + $extra,
        );
    }

    private function authenticatorFor(
        Entry $user,
        ?PasswordPolicy $policy,
        Entry ...$administration,
    ): PasswordPolicyAwareAuthenticator {
        $container = $this->containerFor(EntryFixture::inMemoryStorage(...$this->directoryHolding(
            $user,
            ...$administration,
        )));
        $this->backend = $container->get(StorageReadBackend::class);

        $nameResolver = $container->get(BindNameResolverInterface::class);
        $eventLogger = new EventLogger(
            $this->logger,
            EventLogPolicy::all()->withExceptionTraces(),
        );
        $accountStates = $this->fromContainer(
            AccountStateEvaluator::class,
            [ClockInterface::class => $this->clock],
        );
        $guard = new PasswordPolicyBindGuard(
            $this->fromContainer(
                BindFailureRecorder::class,
                [ClockInterface::class => $this->clock],
            ),
            $this->fromContainer(
                BindSuccessRecorder::class,
                [ClockInterface::class => $this->clock],
            ),
            new EntryBindStrategy(
                $accountStates,
                $container->get(WriteOperationDispatcher::class),
                $eventLogger,
            ),
            new BindOutcomeReporter(
                $this->context,
                $eventLogger,
                new AccountChangeReporter($eventLogger),
                reportAccountLock: true,
            ),
            $this->sleeper,
            $accountStates,
        );

        return new PasswordPolicyAwareAuthenticator(
            new PasswordAuthenticator(
                $nameResolver,
                $this->backend,
                $this->fromContainer(PasswordStorageService::class),
                new FixedPasswordStorageSelector($this->fromContainer(PasswordStorageService::class)),
            ),
            $nameResolver,
            $this->backend,
            new PasswordPolicyResolver(
                $this->backend,
                new DefaultPolicySource(
                    $this->backend,
                    $policy,
                ),
                new GoverningSubentryResolver(
                    $this->backend,
                    new SubtreeSpecificationEvaluator($container->get(FilterEvaluatorInterface::class)),
                    $container->get(AttributeTypeSpelling::class),
                ),
            ),
            $guard,
            new NoCredentialPolicyGate(),
        );
    }

    /**
     * A connection's authenticator on a read-only replica holding the user, recording binds in its local state.
     */
    private function replicaAuthenticatorFor(PasswordPolicy $policy): PasswordPolicyAwareAuthenticator
    {
        $options = TestServerOptions::replicaOn(PdoConfig::forSqlite(':memory:'))
            ->setLogger($this->logger);
        $container = KeyedNamingContexts::in(Container::forServer(
            $options,
            [ClockInterface::class => $this->clock],
        ));
        $writes = $container->get(WriteEntryInterface::class);

        // The replica's own node entry, carrying no credential policy, which otherwise refuses every account.
        $node = NodeEntry::build(
            $options->getReplicationConfig()->getId() ?? throw new RuntimeException('A replica has a node id.'),
            NodeRole::ReadOnly,
        );
        $synced = [
            Entry::fromArray(
                ConfigDn::Password->value,
                [PasswordSection::DEFAULT_POLICY => ConfigDn::DefaultPasswordPolicy->value],
            ),
            PolicyEntry::build(
                ConfigDn::DefaultPasswordPolicy,
                $policy,
            ),
        ];

        foreach ([...$this->directoryHolding($this->user()), $node, ...$synced] as $entry) {
            $writes->store(EntryFixture::withUuid($entry));
        }

        return $container->forConnection(
            $this->createMock(Socket::class),
            new ConnectionContext(),
        )->get(PasswordPolicyAwareAuthenticator::class);
    }

    /**
     * The user below dc=foo,dc=bar, which is an administrative point when any administrative entries are given.
     *
     * @return list<Entry>
     */
    private function directoryHolding(
        Entry $user,
        Entry ...$administration,
    ): array {
        $base = [
            'objectClass' => ['domain'],
            'dc' => ['foo'],
        ];
        if ($administration !== []) {
            $base['administrativeRole'] = ['2.5.23.4'];
        }

        return [
            Entry::fromArray(
                'dc=foo,dc=bar',
                $base,
            ),
            ...array_values($administration),
            $user,
        ];
    }

    /**
     * @param array<string, list<string>> $extra
     */
    private function subentry(
        string $dn,
        string $specification,
        bool $policy = true,
        array $extra = [],
    ): Entry {
        $attributes = [
            'objectClass' => ['subentry'],
            'cn' => [(new Dn($dn))->getRdn()->getValue()],
            'subtreeSpecification' => [$specification],
        ];
        if ($policy) {
            $attributes['objectClass'][] = 'pwdPolicy';
            $attributes['pwdAttribute'] = ['userPassword'];
        }

        return Entry::fromArray(
            $dn,
            $attributes + $extra,
        );
    }

    private function attemptBind(
        PasswordPolicyAwareAuthenticator $authenticator,
        string $password,
        ?string $dn = null,
    ): void {
        try {
            $authenticator->authenticate(
                $dn ?? self::USER_DN,
                $password,
            );
        } catch (OperationException) {
            // Expected for the failure-path scenarios under test.
        }
    }

    private function minutesAgo(int $minutes): string
    {
        return GeneralizedTime::format(
            $this->clock
                ->now()
                ->sub(new DateInterval(sprintf('PT%dM', $minutes))),
        );
    }

    private function minutesFromNow(int $minutes): string
    {
        return GeneralizedTime::format(
            $this->clock
                ->now()
                ->add(new DateInterval(sprintf('PT%dM', $minutes))),
        );
    }

    private function storedValue(string $attribute): ?string
    {
        return $this->backend
            ->get(new Dn(self::USER_DN))
            ?->get($attribute)
            ?->firstValue();
    }

    /**
     * @return list<string>
     */
    private function storedValues(string $attribute): array
    {
        return array_values(
            $this->backend
                ->get(new Dn(self::USER_DN))
                ?->get($attribute)
                ?->getValues() ?? [],
        );
    }

    private function assertEventRecorded(ServerEvent $event): void
    {
        $events = [];
        foreach ($this->logger->records as $record) {
            $recorded = $record['context']['event'] ?? null;
            if (is_string($recorded)) {
                $events[] = $recorded;
            }
        }

        self::assertContains(
            $event->value,
            $events,
        );
    }

    private function assertNoEventRecorded(ServerEvent $event): void
    {
        self::assertNotContains(
            $event->value,
            $this->logger->events(),
        );
    }

    /**
     * @return list<mixed>
     */
    private function accountEvents(): array
    {
        return array_values(array_filter(
            $this->logger->events(),
            static fn(mixed $event): bool => in_array(
                $event,
                [
                    ServerEvent::PasswordPolicyAccountLocked->value,
                    ServerEvent::PasswordPolicyAccountUnlocked->value,
                ],
                true,
            ),
        ));
    }

    /**
     * @param positive-int $maxFailure
     */
    private function lockoutAfter(int $maxFailure): PasswordPolicy
    {
        return new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 3600,
                maxFailure: $maxFailure,
            ),
        );
    }

    private function assertRefusedAs(AccountState $state): void
    {
        self::assertSame(
            [$state->value],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyBindRefused,
                EventContext::REASON,
            ),
        );
    }
}

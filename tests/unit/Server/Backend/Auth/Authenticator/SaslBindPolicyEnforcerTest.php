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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\Authenticator;

use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Control\PwdPolicyResponseControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\SaslBindPolicyEnforcer;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\StorageReadBackend;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindOutcomeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\EntryBindStrategy;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyBindGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\Subentry\GoverningSubentryResolver;
use FreeDSx\Ldap\Server\Subentry\SubtreeSpecificationEvaluator;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class SaslBindPolicyEnforcerTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private FrozenClock $clock;

    private StorageReadBackend $backend;

    private PasswordPolicyContext $context;

    private RecordingSleeper $sleeper;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->context = new PasswordPolicyContext();
        $this->context->setResponseRequested(true);
        $this->sleeper = new RecordingSleeper();
    }

    public function test_without_a_policy_it_does_nothing(): void
    {
        $enforcer = $this->enforcer(null);

        $enforcer->recordFailure(self::USER_DN);

        self::assertNull($enforcer->preBind(
            self::USER_DN,
            new Dn(self::USER_DN),
        ));
        self::assertNull($this->context->getOutcome());
        self::assertNull($this->context->buildResponseControl());
        self::assertFalse($enforcer->mustChangePassword());
    }

    public function test_null_username_failure_is_ignored(): void
    {
        $this->enforcer($this->delayPolicy())->recordFailure(null);

        self::assertNull($this->context->getOutcome());
        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    public function test_a_failure_for_an_unknown_name_is_delayed_as_a_known_one(): void
    {
        $this->enforcer($this->delayPolicy())->recordFailure('cn=nobody,dc=foo,dc=bar');

        self::assertSame(
            [2.0],
            $this->sleeper->durations,
        );
    }

    public function test_a_failure_for_a_name_several_entries_share_is_delayed_as_an_unknown_name(): void
    {
        $this->enforcer(
            $this->delayPolicy(),
            ['uid' => 'dup'],
            Entry::fromArray(
                'cn=other,dc=foo,dc=bar',
                [
                    'objectClass' => ['inetOrgPerson'],
                    'cn' => ['other'],
                    'sn' => ['Other'],
                    'uid' => ['dup'],
                    'userPassword' => ['12345'],
                ],
            ),
        )->recordFailure('dup');

        self::assertSame(
            [2.0],
            $this->sleeper->durations,
        );
    }

    public function test_a_failure_for_an_unknown_dn_is_delayed_by_the_policy_subentry_governing_its_position(): void
    {
        $this->enforcer(
            $this->delayPolicy(),
            [],
            Entry::fromArray(
                'ou=delayed,dc=foo,dc=bar',
                [
                    'objectClass' => ['organizationalUnit'],
                    'administrativeRole' => ['2.5.23.4'],
                ],
            ),
            Entry::fromArray(
                'cn=policy,ou=delayed,dc=foo,dc=bar',
                [
                    'objectClass' => [
                        'subentry',
                        PasswordPolicyOid::NAME_PWD_POLICY,
                    ],
                    'subtreeSpecification' => ['{ }'],
                    'pwdAttribute' => ['userPassword'],
                    'pwdMinDelay' => ['3'],
                    'pwdMaxDelay' => ['3'],
                ],
            ),
        )->recordFailure('cn=nobody,ou=delayed,dc=foo,dc=bar');

        self::assertSame(
            [3.0],
            $this->sleeper->durations,
        );
    }

    public function test_failure_is_recorded_through_the_guard(): void
    {
        $this->enforcer($this->lockoutPolicy())->recordFailure(self::USER_DN);

        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $this->context->getOutcome()?->errorCode,
        );
        self::assertNotNull(
            $this->backend
                ->get(new Dn(self::USER_DN))
                ?->get(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
        );
    }

    public function test_a_failed_exchange_on_a_locked_account_is_refused_without_recording_a_failure(): void
    {
        $enforcer = $this->enforcer(
            $this->lockoutPolicy(),
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
        );

        try {
            $enforcer->recordFailure(self::USER_DN);
            self::fail('Expected an OperationException.');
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
        self::assertNull(
            $this->backend
                ->get(new Dn(self::USER_DN))
                ?->get(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
        );
    }

    public function test_a_failed_exchange_on_an_account_whose_policy_cannot_be_read_is_refused_as_a_wrong_password(): void
    {
        $enforcer = $this->enforcer(
            $this->lockoutPolicy(),
            [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY => 'dc=foo,dc=bar'],
        );

        try {
            $enforcer->recordFailure(self::USER_DN);
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertNull(
            $this->backend
                ->get(new Dn(self::USER_DN))
                ?->get(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
        );
    }

    public function test_a_completed_exchange_on_an_account_whose_policy_cannot_be_read_is_refused_as_a_wrong_password(): void
    {
        $enforcer = $this->enforcer(
            $this->lockoutPolicy(),
            [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY => 'dc=foo,dc=bar'],
        );

        try {
            $enforcer->preBind(
                self::USER_DN,
                new Dn(self::USER_DN),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }
    }

    public function test_an_account_whose_policy_cannot_be_read_waits_as_an_unknown_name_does(): void
    {
        $enforcer = $this->enforcer(
            $this->delayPolicy(),
            [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY => 'dc=foo,dc=bar'],
        );

        try {
            $enforcer->recordFailure(self::USER_DN);
        } catch (OperationException) {
        }
        try {
            $enforcer->preBind(
                self::USER_DN,
                new Dn(self::USER_DN),
            );
        } catch (OperationException) {
        }
        $enforcer->recordFailure('cn=nobody,dc=foo,dc=bar');

        self::assertSame(
            [2.0, 2.0, 2.0],
            $this->sleeper->durations,
        );
    }

    public function test_a_locked_account_is_refused_once_the_exchange_completes(): void
    {
        $enforcer = $this->enforcer(
            $this->lockoutPolicy(),
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
        );

        try {
            $enforcer->preBind(
                self::USER_DN,
                new Dn(self::USER_DN),
            );
            self::fail('Expected an OperationException.');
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

    public function test_a_disabled_account_no_policy_governs_is_refused_once_the_exchange_completes(): void
    {
        $enforcer = $this->enforcer(
            null,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
        );

        try {
            $enforcer->preBind(
                self::USER_DN,
                new Dn(self::USER_DN),
            );
            self::fail('Expected an OperationException.');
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

    public function test_a_failed_exchange_on_a_disabled_account_no_policy_governs_is_refused_as_the_disable(): void
    {
        $enforcer = $this->enforcer(
            null,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
        );

        try {
            $enforcer->recordFailure(self::USER_DN);
            self::fail('Expected an OperationException.');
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

    public function test_must_change_flags_the_context_and_surfaces_a_control(): void
    {
        $enforcer = $this->enforcer(
            new PasswordPolicy(
                change: new PasswordChangeRules(mustChange: true),
            ),
            [PasswordPolicyOid::NAME_PWD_RESET => 'TRUE'],
        );

        $this->succeed($enforcer);

        self::assertTrue($enforcer->mustChangePassword());

        $control = $this->context->buildResponseControl();
        self::assertInstanceOf(
            PwdPolicyResponseControl::class,
            $control,
        );
        self::assertSame(
            PwdPolicyError::CHANGE_AFTER_RESET,
            $control->getError(),
        );
    }

    public function test_clean_success_carries_no_control(): void
    {
        $enforcer = $this->enforcer(new PasswordPolicy());

        $this->succeed($enforcer);

        self::assertNull($this->context->buildResponseControl());
        self::assertFalse($enforcer->mustChangePassword());
    }

    private function succeed(SaslBindPolicyEnforcer $enforcer): void
    {
        $attempt = $enforcer->preBind(
            self::USER_DN,
            new Dn(self::USER_DN),
        );
        self::assertNotNull($attempt);

        $enforcer->recordSuccess($attempt);
    }

    /**
     * @param array<string, string> $userAttrs
     */
    private function enforcer(
        ?PasswordPolicy $policy,
        array $userAttrs = [],
        Entry ...$others,
    ): SaslBindPolicyEnforcer {
        $container = $this->containerFor(EntryFixture::inMemoryStorage(
            Entry::fromArray(
                'dc=foo,dc=bar',
                [
                    'objectClass' => ['domain'],
                    'dc' => ['foo'],
                ],
            ),
            Entry::fromArray(
                self::USER_DN,
                [
                    'objectClass' => ['inetOrgPerson'],
                    'cn' => ['user'],
                    'sn' => ['User'],
                    'userPassword' => ['12345'],
                ] + $userAttrs,
            ),
            ...$others,
        ));
        $this->backend = $container->get(StorageReadBackend::class);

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
            ),
            new BindOutcomeReporter(
                $this->context,
                new EventLogger(
                    null,
                    EventLogPolicy::all(),
                ),
                new AccountChangeReporter(new EventLogger(null)),
                reportAccountLock: true,
            ),
            $this->sleeper,
            $accountStates,
        );

        return new SaslBindPolicyEnforcer(
            $container->get(BindNameResolverInterface::class),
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
            $this->context,
        );
    }

    private function lockoutPolicy(): PasswordPolicy
    {
        return new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            ),
        );
    }

    private function delayPolicy(): PasswordPolicy
    {
        return new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                minDelay: 2,
                maxDelay: 4,
            ),
        );
    }
}

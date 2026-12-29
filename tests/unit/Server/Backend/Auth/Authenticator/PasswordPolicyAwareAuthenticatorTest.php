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

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AmbiguousBindNameException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\EntryAuthenticatorInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGateInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NoCredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\PasswordPolicyAwareAuthenticator;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteRequestInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindOutcomeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\EntryBindStrategy;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyBindGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class PasswordPolicyAwareAuthenticatorTest extends TestCase
{
    use ServerContainerTrait;

    private const DN = 'cn=foo,dc=example,dc=com';

    private const NOT_A_POLICY_DN = 'dc=example,dc=com';

    private EntryAuthenticatorInterface&MockObject $inner;

    private BindNameResolverInterface&MockObject $nameResolver;

    /**
     * @var list<true>
     */
    private array $writes;

    /**
     * @var list<string>
     */
    private array $reads;

    private PasswordPolicyContext $context;

    private RecordingSleeper $sleeper;

    protected function setUp(): void
    {
        $this->sleeper = new RecordingSleeper();
        $this->inner = $this->createMock(EntryAuthenticatorInterface::class);
        $this->nameResolver = $this->createMock(BindNameResolverInterface::class);
        $this->writes = [];
        $this->reads = [];
        $this->context = new PasswordPolicyContext();
    }

    public function test_delegates_when_no_entry_is_found(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn(null);
        $token = $this->expectInnerReturnsToken();

        $result = $this->authenticator(new PasswordPolicy())->authenticate(
            'foo',
            'secret',
        );

        self::assertSame(
            $token,
            $result,
        );
        self::assertNull($this->context->getOutcome());
    }

    public function test_a_name_admitted_without_an_entry_looks_up_no_policy(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn(null);
        $this->expectInnerReturnsToken();
        $this->inner
            ->expects(self::never())
            ->method('verifyDummy');

        $this->authenticator(new PasswordPolicy())->authenticate(
            'foo',
            'secret',
        );

        self::assertSame(
            [],
            $this->reads,
        );
    }

    public function test_a_failure_other_than_wrong_credentials_without_an_entry_looks_up_no_policy(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn(null);
        $this->inner
            ->method('authenticateEntry')
            ->willThrowException(new OperationException(
                'Server is busy.',
                ResultCode::BUSY,
            ));
        $this->inner
            ->expects(self::never())
            ->method('verifyDummy');

        try {
            $this->authenticator(new PasswordPolicy(lockout: new PasswordLockoutRules(
                minDelay: 2,
                maxDelay: 4,
            )))->authenticate(
                'foo',
                'secret',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [
                    ResultCode::BUSY,
                    [],
                    [],
                ],
                [
                    $e->getCode(),
                    $this->reads,
                    $this->sleeper->durations,
                ],
            );
        }
    }

    public function test_an_unknown_name_is_checked_and_delayed_under_the_same_policy(): void
    {
        $policy = new PasswordPolicy(lockout: new PasswordLockoutRules(
            minDelay: 2,
            maxDelay: 4,
        ));
        $this->nameResolver
            ->method('resolve')
            ->willReturn(null);
        $this->inner
            ->method('authenticateEntry')
            ->willThrowException(new OperationException(
                'Invalid credentials.',
                ResultCode::INVALID_CREDENTIALS,
            ));
        $this->inner
            ->expects(self::once())
            ->method('verifyDummy')
            ->with(
                'wrong',
                self::identicalTo($policy),
            );

        try {
            $this->authenticator($policy)->authenticate(
                'foo',
                'wrong',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [
                    ResultCode::INVALID_CREDENTIALS,
                    [2.0],
                    [ConfigDn::Password->value],
                ],
                [
                    $e->getCode(),
                    $this->sleeper->durations,
                    $this->reads,
                ],
            );
        }
    }

    /**
     * @return array<string, array{?PasswordPolicy, ?Entry}>
     */
    public static function resolvedEntryProvider(): array
    {
        return [
            'an entry a policy governs' => [
                new PasswordPolicy(),
                self::entry(),
            ],
            'an entry no policy governs' => [
                null,
                self::entry(),
            ],
            'an entry whose policy cannot be read' => [
                new PasswordPolicy(),
                self::entry([PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY => self::NOT_A_POLICY_DN]),
            ],
            'no entry' => [
                new PasswordPolicy(),
                null,
            ],
        ];
    }

    #[DataProvider('resolvedEntryProvider')]
    public function test_the_password_is_checked_against_what_the_name_resolved_to(
        ?PasswordPolicy $policy,
        ?Entry $resolved,
    ): void {
        $this->nameResolver
            ->method('resolve')
            ->willReturn($resolved);
        $this->inner
            ->expects(self::once())
            ->method('authenticateEntry')
            ->with(
                'foo',
                'wrong',
                self::identicalTo($resolved),
            )
            ->willThrowException(new OperationException(
                'Invalid credentials.',
                ResultCode::INVALID_CREDENTIALS,
            ));

        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->authenticator(
            $policy,
            $this->notAPolicy(),
        )->authenticate(
            'foo',
            'wrong',
        );
    }

    /**
     * @return array<string, array{Closure(): BindToken}>
     */
    public static function innerAnswerProvider(): array
    {
        return [
            'accepted' => [
                static fn(): BindToken => BindToken::fromDn(self::DN),
            ],
            'refused' => [
                static fn(): BindToken => throw new OperationException(
                    'Invalid credentials.',
                    ResultCode::INVALID_CREDENTIALS,
                ),
            ],
            'refused as ambiguous' => [
                static fn(): BindToken => throw new AmbiguousBindNameException('uid'),
            ],
        ];
    }

    /**
     * @param Closure(): BindToken $innerAnswer
     */
    #[DataProvider('innerAnswerProvider')]
    public function test_an_ambiguous_name_is_refused_as_an_unknown_one_whatever_the_inner_authenticator_answers(
        Closure $innerAnswer,
    ): void {
        $ambiguous = new AmbiguousBindNameException('uid');
        $policy = new PasswordPolicy(lockout: new PasswordLockoutRules(
            minDelay: 2,
            maxDelay: 4,
        ));
        $this->nameResolver
            ->method('resolve')
            ->willThrowException($ambiguous);
        $this->inner
            ->expects(self::once())
            ->method('verifyDummy')
            ->with(
                'secret',
                self::identicalTo($policy),
            );
        $this->inner
            ->expects(self::once())
            ->method('authenticateEntry')
            ->with(
                'dup',
                'secret',
                null,
            )
            ->willReturnCallback($innerAnswer);
        $refusal = null;

        try {
            $this->authenticator($policy)->authenticate(
                'dup',
                'secret',
            );
        } catch (OperationException $e) {
            $refusal = $e;
        }

        self::assertSame(
            [
                ResultCode::INVALID_CREDENTIALS,
                'Invalid credentials.',
                $ambiguous,
                [2.0],
                [ConfigDn::Password->value],
                [],
            ],
            [
                $refusal?->getCode(),
                $refusal?->getMessage(),
                $refusal?->getPrevious(),
                $this->sleeper->durations,
                $this->reads,
                $this->writes,
            ],
        );
    }

    /**
     * @return array<string, array{bool, ?PasswordPolicy, list<float>}>
     */
    public static function refusedTokenProvider(): array
    {
        $policy = new PasswordPolicy(lockout: new PasswordLockoutRules(
            minDelay: 2,
            maxDelay: 4,
        ));

        return [
            'no entry resolved' => [false, $policy, [2.0]],
            'no policy applies' => [true, null, []],
            'a policy applies' => [true, $policy, [2.0]],
        ];
    }

    /**
     * @param list<float> $delays
     */
    #[DataProvider('refusedTokenProvider')]
    public function test_a_token_the_credential_policy_refuses_is_refused_as_an_unknown_name(
        bool $isResolved,
        ?PasswordPolicy $policy,
        array $delays,
    ): void {
        $this->nameResolver
            ->method('resolve')
            ->willReturn($isResolved ? self::entry() : null);
        $this->expectInnerReturnsToken();
        $credentialPolicy = $this->createStub(CredentialPolicyGateInterface::class);
        $credentialPolicy
            ->method('refuses')
            ->willReturn(true);
        $refusal = null;

        try {
            $this->authenticator(
                $policy,
                credentialPolicy: $credentialPolicy,
            )->authenticate(
                'foo',
                'secret',
            );
        } catch (OperationException $e) {
            $refusal = $e;
        }

        self::assertSame(
            [
                ResultCode::INVALID_CREDENTIALS,
                null,
                $delays,
                [],
                null,
            ],
            [
                $refusal?->getCode(),
                $refusal?->getPrevious(),
                $this->sleeper->durations,
                $this->writes,
                $this->context->getOutcome(),
            ],
        );
    }

    public function test_delegates_when_no_policy_applies(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn(self::entry());
        $token = $this->expectInnerReturnsToken();

        $result = $this->authenticator(null)->authenticate(
            'foo',
            'secret',
        );

        self::assertSame(
            $token,
            $result,
        );
        self::assertNull($this->context->getOutcome());
    }

    public function test_a_disabled_account_no_policy_governs_is_refused_after_its_password_is_checked(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn($this->lockedEntry());
        $this->inner
            ->expects(self::once())
            ->method('authenticateEntry')
            ->willReturn(BindToken::fromDn(self::DN));

        try {
            $this->authenticator(null)->authenticate(
                'foo',
                'secret',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertSame(
            [],
            $this->writes,
        );
        self::assertTrue($this->context->getOutcome()?->denied);
    }

    public function test_a_wrong_password_for_a_disabled_account_no_policy_governs_is_refused_as_the_disable(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn($this->lockedEntry());
        $this->inner
            ->expects(self::once())
            ->method('authenticateEntry')
            ->willThrowException(new OperationException(
                'Invalid credentials.',
                ResultCode::INVALID_CREDENTIALS,
            ));

        try {
            $this->authenticator(null)->authenticate(
                'foo',
                'wrong',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertSame(
            [],
            $this->writes,
        );
        self::assertTrue($this->context->getOutcome()?->denied);
    }

    public function test_a_locked_account_is_refused_after_its_password_is_checked(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn($this->lockedEntry());
        $this->inner
            ->expects(self::once())
            ->method('authenticateEntry')
            ->willReturn(BindToken::fromDn(self::DN));

        try {
            $this->authenticator(new PasswordPolicy())->authenticate(
                'foo',
                'secret',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertSame(
            [],
            $this->writes,
        );
    }

    public function test_an_account_whose_policy_cannot_be_read_is_refused_after_its_password_is_checked(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn(self::entry([PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY => self::NOT_A_POLICY_DN]));
        $this->inner
            ->expects(self::once())
            ->method('authenticateEntry')
            ->willReturn(BindToken::fromDn(self::DN));

        try {
            $this->authenticator(
                new PasswordPolicy(),
                $this->notAPolicy(),
            )->authenticate(
                'foo',
                'secret',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }
    }

    public function test_a_wrong_password_for_an_account_whose_policy_cannot_be_read_is_refused_alike(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn(self::entry([PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY => self::NOT_A_POLICY_DN]));
        $this->inner
            ->method('authenticateEntry')
            ->willThrowException(new OperationException(
                'Invalid credentials.',
                ResultCode::INVALID_CREDENTIALS,
            ));

        try {
            $this->authenticator(
                new PasswordPolicy(),
                $this->notAPolicy(),
            )->authenticate(
                'foo',
                'wrong',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertSame(
            [],
            $this->writes,
        );
    }

    public function test_an_unknown_name_is_refused_as_invalid_credentials_when_the_default_policy_cannot_be_read(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn(null);
        $this->inner
            ->method('authenticateEntry')
            ->willThrowException(new OperationException(
                'Invalid credentials.',
                ResultCode::INVALID_CREDENTIALS,
            ));

        try {
            $this->authenticator(
                null,
                [
                    ConfigDn::Password->value => Entry::fromArray(
                        ConfigDn::Password->value,
                        [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY => ConfigDn::DefaultPasswordPolicy->value],
                    ),
                ],
            )->authenticate(
                'foo',
                'wrong',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
    }

    public function test_a_wrong_password_for_a_locked_account_is_refused_without_recording_a_failure(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn($this->lockedEntry());
        $this->inner
            ->expects(self::once())
            ->method('authenticateEntry')
            ->willThrowException(new OperationException(
                'Invalid credentials.',
                ResultCode::INVALID_CREDENTIALS,
            ));

        try {
            $this->authenticator($this->lockoutPolicy())->authenticate(
                'foo',
                'wrong',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertSame(
            [],
            $this->writes,
        );
        self::assertTrue($this->context->getOutcome()?->denied);
    }

    public function test_a_locked_account_is_refused_even_when_the_password_check_fails_otherwise(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn($this->lockedEntry());
        $this->inner
            ->method('authenticateEntry')
            ->willThrowException(new OperationException(
                'Server is busy.',
                ResultCode::BUSY,
            ));

        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->authenticator($this->lockoutPolicy())->authenticate(
            'foo',
            'secret',
        );
    }

    public function test_successful_bind_records_outcome(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn(self::entry());
        $token = $this->expectInnerReturnsToken();

        $result = $this->authenticator(new PasswordPolicy())->authenticate(
            'foo',
            'secret',
        );

        self::assertSame(
            $token,
            $result,
        );
        self::assertFalse($this->context->getOutcome()?->denied);
    }

    public function test_invalid_credentials_records_a_failure(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn(self::entry());
        $this->inner
            ->method('authenticateEntry')
            ->willThrowException(new OperationException(
                'Invalid credentials.',
                ResultCode::INVALID_CREDENTIALS,
            ));

        try {
            $this->authenticator($this->lockoutPolicy())->authenticate(
                'foo',
                'secret',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }

        self::assertCount(
            1,
            $this->writes,
        );
    }

    public function test_non_credential_failure_is_not_recorded(): void
    {
        $this->nameResolver
            ->method('resolve')
            ->willReturn(self::entry());
        $this->inner
            ->method('authenticateEntry')
            ->willThrowException(new OperationException(
                'Server is busy.',
                ResultCode::BUSY,
            ));

        try {
            $this->authenticator($this->lockoutPolicy())->authenticate(
                'foo',
                'secret',
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::BUSY,
                $e->getCode(),
            );
        }

        self::assertSame(
            [],
            $this->writes,
        );
    }

    /**
     * @param array<string, Entry> $stored Entries the backend serves, keyed by DN.
     */
    private function authenticator(
        ?PasswordPolicy $policy,
        array $stored = [],
        CredentialPolicyGateInterface $credentialPolicy = new NoCredentialPolicyGate(),
    ): PasswordPolicyAwareAuthenticator {
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend->method('get')->willReturnCallback(
            function (Dn $dn) use ($stored): ?Entry {
                $this->reads[] = $dn->toString();

                return $stored[$dn->toString()] ?? null;
            },
        );
        $updates = $this->createMock(WriteHandlerInterface::class);
        $updates->method('handle')->willReturnCallback(
            function (WriteRequestInterface $request, WriteContext $context): void {
                $this->writes[] = true;
            },
        );
        $clock = FrozenClock::fromString('2026-05-20T12:00:00Z');
        $accountStates = $this->fromContainer(
            AccountStateEvaluator::class,
            [ClockInterface::class => $clock],
        );
        $guard = new PasswordPolicyBindGuard(
            $this->fromContainer(
                BindFailureRecorder::class,
                [ClockInterface::class => $clock],
            ),
            $this->fromContainer(
                BindSuccessRecorder::class,
                [ClockInterface::class => $clock],
            ),
            new EntryBindStrategy(
                $accountStates,
                $updates,
            ),
            new BindOutcomeReporter(
                $this->context,
                new EventLogger(null),
                new AccountChangeReporter(new EventLogger(null)),
            ),
            $this->sleeper,
            $accountStates,
        );

        return new PasswordPolicyAwareAuthenticator(
            $this->inner,
            $this->nameResolver,
            $backend,
            new PasswordPolicyResolver(
                $backend,
                new DefaultPolicySource(
                    $backend,
                    $policy,
                ),
            ),
            $guard,
            $credentialPolicy,
        );
    }

    /**
     * @return array<string, Entry>
     */
    private function notAPolicy(): array
    {
        return [
            self::NOT_A_POLICY_DN => Entry::fromArray(
                self::NOT_A_POLICY_DN,
                ['objectClass' => 'domain'],
            ),
        ];
    }

    private function expectInnerReturnsToken(): BindToken
    {
        $token = BindToken::fromDn(
            self::DN,
        );
        $this->inner
            ->method('authenticateEntry')
            ->willReturn($token);

        return $token;
    }

    /**
     * @param array<string, string> $attributes
     */
    private static function entry(array $attributes = []): Entry
    {
        return Entry::fromArray(
            new Dn(self::DN),
            $attributes + ['entryUUID' => 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'],
        );
    }

    private function lockedEntry(): Entry
    {
        return self::entry([
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
        ]);
    }

    private function lockoutPolicy(): PasswordPolicy
    {
        return new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            ),
        );
    }
}

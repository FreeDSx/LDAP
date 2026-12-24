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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Guard;

use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Logging\BindRefusedReason;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindOutcomeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;

final class BindOutcomeReporterTest extends TestCase
{
    private const DN = 'cn=foo,dc=example,dc=com';

    private RecordingLogger $logger;

    private PasswordPolicyContext $context;

    private BindOutcomeReporter $subject;

    protected function setUp(): void
    {
        $this->logger = new RecordingLogger();
        $this->context = new PasswordPolicyContext();
        $this->subject = $this->reporter();
    }

    public function test_a_refusal_reaches_the_response_without_its_reason(): void
    {
        $this->subject->refused(
            $this->attempt(),
            PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED),
            AccountState::Disabled,
        );

        self::assertEquals(
            PasswordPolicyOutcome::refused(null),
            $this->context->getOutcome(),
        );
    }

    public function test_a_refusal_reaches_the_response_with_its_reason_when_configured(): void
    {
        $this->reporter(reportAccountLock: true)->refused(
            $this->attempt(),
            PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED),
            AccountState::Disabled,
        );

        self::assertEquals(
            PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED),
            $this->context->getOutcome(),
        );
    }

    public function test_a_refusal_is_logged_with_the_state_that_refused_it_and_not_as_a_lock(): void
    {
        $this->subject->refused(
            $this->attempt(),
            PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED),
            AccountState::Idle,
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyBindRefused->value],
            $this->logger->events(),
        );
        self::assertSame(
            'idle',
            $this->logger->records[0]['context'][EventContext::REASON] ?? null,
        );
    }

    public function test_a_lock_reaches_the_response_without_its_reason(): void
    {
        $this->subject->locked(PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED));

        self::assertEquals(
            PasswordPolicyOutcome::refused(null),
            $this->context->getOutcome(),
        );
    }

    public function test_a_lock_reaches_the_response_with_its_reason_when_configured(): void
    {
        $this->reporter(reportAccountLock: true)->locked(PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED));

        self::assertEquals(
            PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED),
            $this->context->getOutcome(),
        );
    }

    public function test_a_stored_lockout_is_logged_with_the_bind_name_as_its_subject_and_the_entry_as_its_target(): void
    {
        $this->subject->changed(
            $this->attempt(),
            $this->recorded(PasswordPolicyOutcome::allow())->withAccountChange(new AccountStateChange(
                [],
                ['20260520120000Z'],
                AccountChangeReason::Failures,
                AccountChangeReason::Expired,
            )),
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyAccountLocked->value],
            $this->logger->events(),
        );
        $this->assertLoggedAgainstTheBind($this->logger->records[0]['context']);
    }

    public function test_a_bind_that_stored_no_account_change_logs_none(): void
    {
        $this->subject->changed(
            $this->attempt(),
            $this->recorded(PasswordPolicyOutcome::allow()),
        );

        self::assertSame(
            [],
            $this->logger->events(),
        );
    }

    public function test_a_refusal_is_logged_with_the_bind_name_as_its_subject_and_the_entry_as_its_target(): void
    {
        $this->subject->refused(
            $this->attempt(),
            PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED),
            AccountState::Disabled,
        );

        $this->assertLoggedAgainstTheBind($this->logger->records[0]['context']);
    }

    public function test_an_expired_password_is_logged_with_the_bind_name_as_its_subject_and_the_entry_as_its_target(): void
    {
        $this->subject->expired(
            $this->attempt(),
            PasswordPolicyOutcome::deny(
                PwdPolicyError::PASSWORD_EXPIRED,
                ResultCode::INVALID_CREDENTIALS,
                'Password has expired.',
            ),
        );

        $this->assertLoggedAgainstTheBind($this->logger->records[0]['context']);
    }

    public function test_a_state_the_storage_rolled_back_is_logged_with_the_bind_and_the_storage_answer(): void
    {
        $this->subject->unrecorded(
            $this->attempt(),
            new StorageBusyException('The transaction kept conflicting with concurrent writes.'),
        );

        $context = $this->logger->records[0]['context'];
        self::assertSame(
            [
                ServerEvent::PasswordPolicyStateNotRecorded->value,
                [EventContext::USERNAME => 'foo'],
                [EventContext::DN => self::DN],
                ResultCode::BUSY,
                'The backend storage is too busy to complete the operation.',
                StorageBusyException::class,
            ],
            [
                $context[EventContext::EVENT] ?? null,
                $context[EventContext::SUBJECT] ?? null,
                $context[EventContext::TARGET] ?? null,
                $context[EventContext::RESULT_CODE] ?? null,
                $context[EventContext::REASON] ?? null,
                $context[EventContext::EXCEPTION_CLASS] ?? null,
            ],
        );
    }

    public function test_an_unreadable_policy_is_logged_with_the_bind_the_policy_and_why(): void
    {
        $this->subject->unreadable(
            'foo',
            new Dn(self::DN),
            new UnreadablePasswordPolicyException(
                new Dn('dc=example,dc=com'),
                new PasswordPolicyException('The entry "dc=example,dc=com" is not a pwdPolicy entry.'),
            ),
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyUnreadable->value],
            $this->logger->events(),
        );
        $context = $this->logger->records[0]['context'];
        self::assertSame(
            [
                [EventContext::USERNAME => 'foo'],
                [
                    EventContext::DN => self::DN,
                    EventContext::POLICY_DN => 'dc=example,dc=com',
                ],
                PasswordPolicyException::class,
            ],
            [
                $context[EventContext::SUBJECT] ?? null,
                $context[EventContext::TARGET] ?? null,
                $context[EventContext::EXCEPTION_CLASS] ?? null,
            ],
        );
    }

    public function test_an_expiry_reaches_the_response_with_its_reason_and_is_logged(): void
    {
        $expired = PasswordPolicyOutcome::deny(
            PwdPolicyError::PASSWORD_EXPIRED,
            ResultCode::INVALID_CREDENTIALS,
            'Password has expired.',
        );

        $this->subject->expired(
            $this->attempt(),
            $expired,
        );

        self::assertSame(
            $expired,
            $this->context->getOutcome(),
        );
        self::assertSame(
            [BindRefusedReason::Expired->value],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyBindRefused,
                EventContext::REASON,
            ),
        );
    }

    public function test_an_unstored_success_reports_no_grace_login(): void
    {
        $this->subject->succeeded(
            $this->attempt(),
            $this->recorded(PasswordPolicyOutcome::allowWithGraceWarning(2))->unstored(),
        );

        self::assertEquals(
            PasswordPolicyOutcome::allow(),
            $this->context->getOutcome(),
        );
        self::assertSame(
            [],
            $this->logger->events(),
        );
    }

    public function test_a_grace_login_is_reported_and_logged(): void
    {
        $this->subject->succeeded(
            $this->attempt(),
            $this->recorded(PasswordPolicyOutcome::allowWithGraceWarning(2)),
        );

        self::assertSame(
            2,
            $this->context->getOutcome()?->graceRemaining,
        );
        self::assertSame(
            [ServerEvent::PasswordPolicyGraceLogin->value],
            $this->logger->events(),
        );
    }

    public function test_a_required_change_is_reported_and_logged(): void
    {
        $this->subject->succeeded(
            $this->attempt(),
            $this->recorded(PasswordPolicyOutcome::allowWithError(PwdPolicyError::CHANGE_AFTER_RESET)),
        );

        self::assertSame(
            PwdPolicyError::CHANGE_AFTER_RESET,
            $this->context->getOutcome()?->errorCode,
        );
        self::assertSame(
            [ServerEvent::PasswordPolicyMustChange->value],
            $this->logger->events(),
        );
    }

    private function reporter(bool $reportAccountLock = false): BindOutcomeReporter
    {
        $eventLogger = new EventLogger(
            $this->logger,
            EventLogPolicy::all(),
        );

        return new BindOutcomeReporter(
            $this->context,
            $eventLogger,
            new AccountChangeReporter($eventLogger),
            $reportAccountLock,
        );
    }

    private function attempt(): PasswordBindAttempt
    {
        return new PasswordBindAttempt(
            name: 'foo',
            dn: new Dn(self::DN),
            uuid: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            state: new UserPasswordState(),
            policy: new PasswordPolicy(),
        );
    }

    /**
     * @param array<string, mixed> $context
     */
    private function assertLoggedAgainstTheBind(array $context): void
    {
        self::assertSame(
            [
                [EventContext::USERNAME => 'foo'],
                [EventContext::DN => self::DN],
                null,
                null,
            ],
            [
                $context[EventContext::SUBJECT] ?? null,
                $context[EventContext::TARGET] ?? null,
                $context[EventContext::USERNAME] ?? null,
                $context[EventContext::DN] ?? null,
            ],
        );
    }

    private function recorded(PasswordPolicyOutcome $outcome): RecordedOutcome
    {
        return new RecordedOutcome(
            $outcome,
            OperationalChanges::none(),
        );
    }
}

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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Account;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;

final class AccountChangeReporterTest extends TestCase
{
    private const DN = 'cn=foo,dc=example,dc=com';

    private RecordingLogger $logger;

    private AccountChangeReporter $subject;

    protected function setUp(): void
    {
        $this->logger = new RecordingLogger();
        $this->subject = new AccountChangeReporter(new EventLogger(
            $this->logger,
            EventLogPolicy::all(),
        ));
    }

    /**
     * @return array<string, array{ServerEvent}>
     */
    public static function accountEventProvider(): array
    {
        return [
            'account_locked' => [ServerEvent::PasswordPolicyAccountLocked],
            'account_unlocked' => [ServerEvent::PasswordPolicyAccountUnlocked],
            'account_disabled' => [ServerEvent::PasswordPolicyAccountDisabled],
            'account_enabled' => [ServerEvent::PasswordPolicyAccountEnabled],
        ];
    }

    #[DataProvider('accountEventProvider')]
    public function test_a_write_keeps_a_capture_of_the_lock_when_any_account_event_is_logged(ServerEvent $event): void
    {
        $capture = (new AccountChangeReporter(new EventLogger(
            $this->logger,
            EventLogPolicy::none()->enable($event),
        )))->capture();

        self::assertNotNull($capture);
    }

    public function test_a_write_keeps_no_capture_when_no_account_event_is_logged(): void
    {
        $capture = (new AccountChangeReporter(new EventLogger(
            $this->logger,
            EventLogPolicy::all()->disable(
                ServerEvent::PasswordPolicyAccountLocked,
                ServerEvent::PasswordPolicyAccountUnlocked,
                ServerEvent::PasswordPolicyAccountDisabled,
                ServerEvent::PasswordPolicyAccountEnabled,
            ),
        )))->capture();

        self::assertNull($capture);
    }

    public function test_a_disable_is_logged_with_the_account_and_who_caused_it_but_no_reason(): void
    {
        $this->subject->report(
            new AccountStateChange(
                [],
                [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                AccountChangeReason::Administrative,
                AccountChangeReason::Administrative,
            ),
            new Dn(self::DN),
            [EventContext::USERNAME => 'admin'],
        );

        $context = $this->logger->records[0]['context'] ?? [];
        self::assertSame(
            [
                ServerEvent::PasswordPolicyAccountDisabled->value,
                [EventContext::DN => self::DN],
                [EventContext::USERNAME => 'admin'],
                false,
            ],
            [
                $context[EventContext::EVENT] ?? null,
                $context[EventContext::TARGET] ?? null,
                $context[EventContext::SUBJECT] ?? null,
                array_key_exists(
                    EventContext::REASON,
                    $context,
                ),
            ],
        );
    }

    public function test_an_enable_that_also_clears_a_lockout_logs_both(): void
    {
        $this->subject->report(
            new AccountStateChange(
                [
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                    '20260520100000Z',
                ],
                [],
                AccountChangeReason::Administrative,
                AccountChangeReason::Administrative,
            ),
            new Dn(self::DN),
            [EventContext::USERNAME => 'admin'],
        );

        self::assertSame(
            [
                ServerEvent::PasswordPolicyAccountEnabled->value,
                ServerEvent::PasswordPolicyAccountUnlocked->value,
            ],
            $this->logger->events(),
        );
    }

    public function test_a_lockout_is_logged_with_its_reason_the_account_and_who_caused_it(): void
    {
        $this->subject->report(
            new AccountStateChange(
                [],
                ['20260520120000Z'],
                AccountChangeReason::Failures,
                AccountChangeReason::Expired,
            ),
            new Dn(self::DN),
            [EventContext::USERNAME => 'foo'],
        );

        $context = $this->logger->records[0]['context'] ?? [];
        self::assertSame(
            [
                ServerEvent::PasswordPolicyAccountLocked->value,
                'failures',
                [EventContext::DN => self::DN],
                [EventContext::USERNAME => 'foo'],
            ],
            [
                $context[EventContext::EVENT] ?? null,
                $context[EventContext::REASON] ?? null,
                $context[EventContext::TARGET] ?? null,
                $context[EventContext::SUBJECT] ?? null,
            ],
        );
    }

    public function test_an_unlock_is_logged_with_its_reason(): void
    {
        $this->subject->report(
            new AccountStateChange(
                ['20260520100000Z'],
                [],
                AccountChangeReason::Failures,
                AccountChangeReason::Success,
            ),
            new Dn(self::DN),
            [EventContext::USERNAME => 'foo'],
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyAccountUnlocked->value],
            $this->logger->events(),
        );
        self::assertSame(
            ['success'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountUnlocked,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_write_that_left_the_lock_as_it_was_logs_nothing(): void
    {
        $this->subject->report(
            new AccountStateChange(
                ['20260520100000Z'],
                ['20260520100000Z'],
                AccountChangeReason::Failures,
                AccountChangeReason::Expired,
            ),
            new Dn(self::DN),
            [EventContext::USERNAME => 'foo'],
        );

        self::assertSame(
            [],
            $this->logger->events(),
        );
    }
}

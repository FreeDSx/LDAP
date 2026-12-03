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
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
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

    public function test_a_write_keeps_a_capture_of_the_lock_when_an_account_event_is_logged(): void
    {
        $capture = (new AccountChangeReporter(new EventLogger(
            $this->logger,
            EventLogPolicy::all()->disable(ServerEvent::PasswordPolicyAccountLocked),
        )))->capture();

        self::assertNotNull($capture);
    }

    public function test_a_write_keeps_no_capture_when_neither_account_event_is_logged(): void
    {
        $capture = (new AccountChangeReporter(new EventLogger(
            $this->logger,
            EventLogPolicy::all()->disable(
                ServerEvent::PasswordPolicyAccountLocked,
                ServerEvent::PasswordPolicyAccountUnlocked,
            ),
        )))->capture();

        self::assertNull($capture);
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

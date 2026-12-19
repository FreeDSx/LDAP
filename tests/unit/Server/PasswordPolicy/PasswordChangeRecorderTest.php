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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\PasswordPolicy\HistoryEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ChangeState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\FindsPolicyChangesTrait;

final class PasswordChangeRecorderTest extends TestCase
{
    use FindsPolicyChangesTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private FrozenClock $clock;

    private PasswordChangeRecorder $subject;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);

        $this->subject = new PasswordChangeRecorder($this->clock);
    }

    public function test_stamps_changed_time(): void
    {
        $changes = $this->subject->record(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(),
        );

        $change = $this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $change->getAttribute()->getValues(),
        );
    }

    public function test_stamps_changed_time_to_the_microsecond(): void
    {
        $this->clock->setTo(new DateTimeImmutable('2026-05-20T12:00:00.123456Z'));

        $changes = $this->subject->record(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(),
        );

        self::assertSame(
            ['20260520120000.123456Z'],
            $this->findChange(
                $changes->changes,
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_zero_history_emits_no_history_change(): void
    {
        $changes = $this->subject->record(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 0),
            ),
        );

        self::assertNull($this->findChangeOrNull(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_HISTORY,
        ));
    }

    public function test_prepends_and_trims_history(): void
    {
        $oldest = $this->historyEntry(
            $this->minutesAgo(180),
            '{BCRYPT}old1',
        );
        $newer = $this->historyEntry(
            $this->minutesAgo(60),
            '{BCRYPT}old2',
        );

        $changes = $this->subject->record(
            ['{BCRYPT}replaced'],
            new UserPasswordState(change: new ChangeState(history: [
                $newer,
                $oldest,
            ])),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 2),
            ),
        );

        $historyChange = $this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_HISTORY,
        );
        $values = $historyChange->getAttribute()->getValues();
        self::assertCount(
            2,
            $values,
        );
        self::assertStringContainsString(
            '{BCRYPT}replaced',
            $values[0],
        );
        self::assertStringContainsString(
            '{BCRYPT}old2',
            $values[1],
        );
    }

    public function test_clears_must_change_failure_and_lock(): void
    {
        $changes = $this->subject->record(
            ['{BCRYPT}hashed'],
            new UserPasswordState(
                lockout: new LockoutState(
                    lockedAt: $this->minutesAgo(5),
                    failureTimes: [$this->minutesAgo(2)],
                    lockValues: ['20260520115500Z'],
                ),
                expiration: new ExpirationState(graceUseTimes: [$this->minutesAgo(1)]),
                change: new ChangeState(mustChange: true),
            ),
            new PasswordPolicy(),
        );

        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_RESET,
        )->isReset());
        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        )->isReset());
        self::assertEquals(
            Change::delete(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                '20260520115500Z',
            ),
            $this->findChange(
                $changes->changes,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            ),
        );
        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        )->isReset());
    }

    public function test_keeps_the_permanent_lock_that_disables_the_account(): void
    {
        $changes = $this->subject->record(
            ['{BCRYPT}hashed'],
            new UserPasswordState(lockout: new LockoutState(
                permanentlyLocked: true,
                lockValues: [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
            )),
            new PasswordPolicy(),
        );

        self::assertNotContains(
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            array_map(
                static fn(Change $change): string => $change->getAttribute()->getName(),
                $changes->changes,
            ),
        );
    }

    public function test_removes_a_lockout_beside_a_permanent_lock_and_keeps_the_permanent_lock(): void
    {
        $changes = $this->subject->record(
            ['{BCRYPT}hashed'],
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->minutesAgo(5),
                permanentlyLocked: true,
                lockValues: [
                    '20260520115500Z',
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ],
            )),
            new PasswordPolicy(),
        );

        self::assertEquals(
            Change::delete(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                '20260520115500Z',
            ),
            $this->findChange(
                $changes->changes,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            ),
        );
    }

    public function test_clean_state_emits_only_changed_time(): void
    {
        $changes = $this->subject->record(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 0),
            ),
        );

        self::assertCount(
            1,
            $changes->changes,
        );
        self::assertSame(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            $changes->changes[0]->getAttribute()->getName(),
        );
    }

    public function test_a_removal_rotates_the_removed_values_into_trimmed_history_and_changes_nothing_else(): void
    {
        $changes = $this->subject->recordRemoval(
            ['{BCRYPT}removed'],
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [$this->minutesAgo(2)]),
                change: new ChangeState(
                    history: [
                        $this->historyEntry(
                            $this->minutesAgo(60),
                            '{BCRYPT}old2',
                        ),
                        $this->historyEntry(
                            $this->minutesAgo(180),
                            '{BCRYPT}old1',
                        ),
                    ],
                    mustChange: true,
                ),
            ),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 2),
            ),
        );

        self::assertSame(
            [PasswordPolicyOid::NAME_PWD_HISTORY],
            array_map(
                static fn(Change $change): string => $change->getAttribute()->getName(),
                $changes->changes,
            ),
        );
        self::assertSame(
            [
                '{BCRYPT}removed',
                '{BCRYPT}old2',
            ],
            array_map(
                static fn(string $value): string => HistoryEntry::decode($value)->data,
                $changes->changes[0]->getAttribute()->getValues(),
            ),
        );
    }

    public function test_a_removal_records_nothing_without_history(): void
    {
        $changes = $this->subject->recordRemoval(
            ['{BCRYPT}removed'],
            new UserPasswordState(),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 0),
            ),
        );

        self::assertTrue($changes->isEmpty());
    }

    public function test_a_removal_of_nothing_records_nothing(): void
    {
        $changes = $this->subject->recordRemoval(
            [],
            new UserPasswordState(change: new ChangeState(history: [$this->historyEntry(
                $this->minutesAgo(60),
                '{BCRYPT}old1',
            )])),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 2),
            ),
        );

        self::assertTrue($changes->isEmpty());
    }

    private function minutesAgo(int $minutes): DateTimeImmutable
    {
        return $this->clock
            ->now()
            ->sub(new DateInterval(sprintf(
                'PT%dM',
                $minutes,
            )));
    }

    private function historyEntry(
        DateTimeImmutable $when,
        string $stored,
    ): HistoryEntry {
        return HistoryEntry::forStoredPassword(
            $when->setTimezone(new DateTimeZone('UTC')),
            $stored,
        );
    }
}

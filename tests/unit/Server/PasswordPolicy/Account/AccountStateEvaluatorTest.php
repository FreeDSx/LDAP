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

use DateTimeImmutable;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ValidityWindow;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class AccountStateEvaluatorTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private AccountStateEvaluator $subject;

    protected function setUp(): void
    {
        $clock = FrozenClock::fromString(self::NOW);
        $this->subject = new AccountStateEvaluator(
            clock: $clock,
            lockout: $this->fromContainer(
                FailureLockout::class,
                [ClockInterface::class => $clock],
            ),
        );
    }

    /**
     * @return array<string, array{UserPasswordState, PasswordPolicy, AccountState}>
     */
    public static function stateProvider(): array
    {
        return [
            'no policy state' => [
                new UserPasswordState(),
                new PasswordPolicy(),
                AccountState::Active,
            ],
            'a permanent lock' => [
                new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
                self::lockoutPolicy(3600),
                AccountState::Disabled,
            ],
            'a lock without a duration' => [
                new UserPasswordState(lockout: new LockoutState(lockedAt: self::at('-5 minutes'))),
                self::lockoutPolicy(null),
                AccountState::LockedOut,
            ],
            'a lock within its duration' => [
                new UserPasswordState(lockout: new LockoutState(lockedAt: self::at('-5 minutes'))),
                self::lockoutPolicy(3600),
                AccountState::LockedOut,
            ],
            'a lock exactly its duration ago' => [
                new UserPasswordState(lockout: new LockoutState(lockedAt: self::at('-3600 seconds'))),
                self::lockoutPolicy(3600),
                AccountState::Active,
            ],
            'a lock past its duration' => [
                new UserPasswordState(lockout: new LockoutState(lockedAt: self::at('-120 minutes'))),
                self::lockoutPolicy(3600),
                AccountState::Active,
            ],
            'before the start time' => [
                new UserPasswordState(validity: new ValidityWindow(startTime: self::at('+1 second'))),
                new PasswordPolicy(),
                AccountState::NotYetValid,
            ],
            'exactly at the start time' => [
                new UserPasswordState(validity: new ValidityWindow(startTime: self::at('+0 seconds'))),
                new PasswordPolicy(),
                AccountState::Active,
            ],
            'exactly at the end time' => [
                new UserPasswordState(validity: new ValidityWindow(endTime: self::at('+0 seconds'))),
                new PasswordPolicy(),
                AccountState::NoLongerValid,
            ],
            'before the end time' => [
                new UserPasswordState(validity: new ValidityWindow(endTime: self::at('+1 second'))),
                new PasswordPolicy(),
                AccountState::Active,
            ],
            'no bind or change within the max idle time' => [
                new UserPasswordState(
                    expiration: new ExpirationState(
                        changedAt: self::at('-120 minutes'),
                        lastSuccess: self::at('-120 minutes'),
                    ),
                ),
                self::idlePolicy(),
                AccountState::Idle,
            ],
            'a last bind exactly the max idle time ago' => [
                new UserPasswordState(expiration: new ExpirationState(lastSuccess: self::at('-60 minutes'))),
                self::idlePolicy(),
                AccountState::Idle,
            ],
            'a recent password change after an old bind' => [
                new UserPasswordState(
                    expiration: new ExpirationState(
                        changedAt: self::at('-1 minute'),
                        lastSuccess: self::at('-120 minutes'),
                    ),
                ),
                self::idlePolicy(),
                AccountState::Idle,
            ],
            'a recent password change before any bind' => [
                new UserPasswordState(expiration: new ExpirationState(changedAt: self::at('-1 minute'))),
                self::idlePolicy(),
                AccountState::Active,
            ],
            'no bind or change since a creation past the max idle time' => [
                new UserPasswordState(expiration: new ExpirationState(createdAt: self::at('-120 minutes'))),
                self::idlePolicy(),
                AccountState::Idle,
            ],
            'no bind or change since a recent creation' => [
                new UserPasswordState(expiration: new ExpirationState(createdAt: self::at('-1 minute'))),
                self::idlePolicy(),
                AccountState::Active,
            ],
            'a recent password change on an entry created long ago' => [
                new UserPasswordState(
                    expiration: new ExpirationState(
                        changedAt: self::at('-1 minute'),
                        createdAt: self::at('-120 minutes'),
                    ),
                ),
                self::idlePolicy(),
                AccountState::Active,
            ],
            'a recent bind on an entry created long ago' => [
                new UserPasswordState(
                    expiration: new ExpirationState(
                        lastSuccess: self::at('-1 minute'),
                        createdAt: self::at('-120 minutes'),
                    ),
                ),
                self::idlePolicy(),
                AccountState::Active,
            ],
            'no bind, change or creation time' => [
                new UserPasswordState(),
                self::idlePolicy(),
                AccountState::Active,
            ],
        ];
    }

    /**
     * @return array<string, array{UserPasswordState, PasswordPolicy, AccountState}>
     */
    public static function precedenceProvider(): array
    {
        $everyPolicy = new PasswordPolicy(
            expiration: new PasswordExpirationRules(maxIdle: 3600),
            lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 3600,
            ),
        );

        return [
            'a disable over a lockout and every other state' => [
                new UserPasswordState(
                    lockout: new LockoutState(
                        lockedAt: self::at('-5 minutes'),
                        permanentlyLocked: true,
                    ),
                    expiration: new ExpirationState(lastSuccess: self::at('-120 minutes')),
                    validity: new ValidityWindow(
                        startTime: self::at('+1 hour'),
                        endTime: self::at('-1 hour'),
                    ),
                ),
                $everyPolicy,
                AccountState::Disabled,
            ],
            'a lockout over the validity window and idle' => [
                new UserPasswordState(
                    lockout: new LockoutState(lockedAt: self::at('-5 minutes')),
                    expiration: new ExpirationState(lastSuccess: self::at('-120 minutes')),
                    validity: new ValidityWindow(
                        startTime: self::at('+1 hour'),
                        endTime: self::at('-1 hour'),
                    ),
                ),
                $everyPolicy,
                AccountState::LockedOut,
            ],
            'not yet valid over no longer valid and idle' => [
                new UserPasswordState(
                    expiration: new ExpirationState(lastSuccess: self::at('-120 minutes')),
                    validity: new ValidityWindow(
                        startTime: self::at('+1 hour'),
                        endTime: self::at('-1 hour'),
                    ),
                ),
                $everyPolicy,
                AccountState::NotYetValid,
            ],
            'no longer valid over idle' => [
                new UserPasswordState(
                    expiration: new ExpirationState(lastSuccess: self::at('-120 minutes')),
                    validity: new ValidityWindow(endTime: self::at('-1 hour')),
                ),
                $everyPolicy,
                AccountState::NoLongerValid,
            ],
        ];
    }

    #[DataProvider('stateProvider')]
    public function test_the_account_state_is_derived_from_its_password_policy_state(
        UserPasswordState $state,
        PasswordPolicy $policy,
        AccountState $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->stateOf(
                $state,
                $policy,
            ),
        );
    }

    #[DataProvider('precedenceProvider')]
    public function test_the_highest_ranked_state_the_account_is_in_wins(
        UserPasswordState $state,
        PasswordPolicy $policy,
        AccountState $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->stateOf(
                $state,
                $policy,
            ),
        );
    }

    public function test_the_lock_state_ignores_the_validity_window_and_idle_time(): void
    {
        self::assertSame(
            AccountState::Active,
            $this->subject->lockStateOf(
                new UserPasswordState(
                    expiration: new ExpirationState(lastSuccess: self::at('-120 minutes')),
                    validity: new ValidityWindow(
                        startTime: self::at('+1 hour'),
                        endTime: self::at('-1 hour'),
                    ),
                ),
                self::idlePolicy(),
            ),
        );
    }

    public function test_the_lock_state_tells_a_disable_from_a_lockout(): void
    {
        self::assertSame(
            [AccountState::Disabled, AccountState::LockedOut],
            [
                $this->subject->lockStateOf(
                    new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
                    self::lockoutPolicy(3600),
                ),
                $this->subject->lockStateOf(
                    new UserPasswordState(lockout: new LockoutState(lockedAt: self::at('-5 minutes'))),
                    self::lockoutPolicy(3600),
                ),
            ],
        );
    }

    /**
     * @return array<string, array{UserPasswordState, AccountState}>
     */
    public static function ungovernedStateProvider(): array
    {
        return [
            'no state' => [
                new UserPasswordState(),
                AccountState::Active,
            ],
            'a disable' => [
                new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
                AccountState::Disabled,
            ],
            'before the start time' => [
                new UserPasswordState(validity: new ValidityWindow(startTime: self::at('+1 second'))),
                AccountState::NotYetValid,
            ],
            'exactly at the end time' => [
                new UserPasswordState(validity: new ValidityWindow(endTime: self::at('+0 seconds'))),
                AccountState::NoLongerValid,
            ],
            'a disable outside the validity window' => [
                new UserPasswordState(
                    lockout: new LockoutState(permanentlyLocked: true),
                    validity: new ValidityWindow(endTime: self::at('-1 hour')),
                ),
                AccountState::Disabled,
            ],
            'a lock from failed binds' => [
                new UserPasswordState(lockout: new LockoutState(lockedAt: self::at('-5 minutes'))),
                AccountState::Active,
            ],
            'no bind for a long time' => [
                new UserPasswordState(expiration: new ExpirationState(lastSuccess: self::at('-1000 days'))),
                AccountState::Active,
            ],
        ];
    }

    #[DataProvider('ungovernedStateProvider')]
    public function test_an_ungoverned_account_is_refused_only_by_what_its_own_entry_decides(
        UserPasswordState $state,
        AccountState $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->ungovernedStateOf($state),
        );
    }

    private static function at(string $modifier): DateTimeImmutable
    {
        return (new DateTimeImmutable(self::NOW))->modify($modifier);
    }

    /**
     * @param int<0, max>|null $duration
     */
    private static function lockoutPolicy(?int $duration): PasswordPolicy
    {
        return new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                enabled: true,
                duration: $duration,
            ),
        );
    }

    private static function idlePolicy(): PasswordPolicy
    {
        return new PasswordPolicy(
            expiration: new PasswordExpirationRules(maxIdle: 3600),
        );
    }
}

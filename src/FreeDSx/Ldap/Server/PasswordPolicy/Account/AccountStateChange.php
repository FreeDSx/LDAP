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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Account;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use InvalidArgumentException;

/**
 * What one write did to an account's stored lock and disable, told from the lock's values as found and as stored.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccountStateChange
{
    /**
     * @var list<string>
     */
    private array $lockoutBefore;

    /**
     * @var list<string>
     */
    private array $lockoutAfter;

    private bool $disabledBefore;

    private bool $disabledAfter;

    /**
     * @param list<string> $before the lock's values as the write found them
     * @param list<string> $after the lock's values as the write stored them
     */
    public function __construct(
        array $before,
        array $after,
        public AccountChangeReason $lockReason,
        public AccountChangeReason $unlockReason,
    ) {
        $this->lockoutBefore = self::lockoutOf($before);
        $this->lockoutAfter = self::lockoutOf($after);
        $this->disabledBefore = count($before) !== count($this->lockoutBefore);
        $this->disabledAfter = count($after) !== count($this->lockoutAfter);
    }

    /**
     * A capture keeping what a change is told from.
     */
    public static function capture(): EntryUpdateCapture
    {
        return new EntryUpdateCapture(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
    }

    /**
     * The change a captured write made, or null when the attempt that committed stored nothing.
     */
    public static function fromCapture(
        EntryUpdateCapture $capture,
        AccountChangeReason $lockReason,
        AccountChangeReason $unlockReason,
    ): ?self {
        $before = $capture->before();
        $after = $capture->after();

        if ($before === null || $after === null) {
            return null;
        }

        return new self(
            self::lockValuesOf($before),
            self::lockValuesOf($after),
            $lockReason,
            $unlockReason,
        );
    }

    /**
     * The change between an account's state as a write found it and as it stored it.
     */
    public static function between(
        UserPasswordState $before,
        UserPasswordState $after,
        AccountChangeReason $lockReason,
        AccountChangeReason $unlockReason,
    ): self {
        return new self(
            $before->lockout->lockValues,
            $after->lockout->lockValues,
            $lockReason,
            $unlockReason,
        );
    }

    /**
     * Whether the write began a lockout, or replaced one with another, on an account it left enabled.
     */
    public function locksOut(): bool
    {
        return !$this->disabledAfter
            && $this->lockoutAfter !== []
            && $this->lockoutAfter !== $this->lockoutBefore;
    }

    /**
     * Whether the write ended a lockout on an account it left enabled.
     */
    public function unlocks(): bool
    {
        return !$this->disabledAfter
            && $this->lockoutBefore !== []
            && $this->lockoutAfter === [];
    }

    /**
     * Whether the write disabled an account that was enabled.
     */
    public function disables(): bool
    {
        return !$this->disabledBefore && $this->disabledAfter;
    }

    /**
     * Whether the write enabled an account that was disabled.
     */
    public function enables(): bool
    {
        return $this->disabledBefore && !$this->disabledAfter;
    }

    /**
     * @return list<string>
     */
    private static function lockValuesOf(Entry $entry): array
    {
        return array_values($entry->get(
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            true,
        )?->getValues() ?? []);
    }

    /**
     * The instants that lock an account out, in one order, leaving out the one that disables it.
     *
     * @param list<string> $values
     *
     * @return list<string>
     */
    private static function lockoutOf(array $values): array
    {
        $lockout = array_values(array_map(
            self::instantOf(...),
            array_filter(
                $values,
                static fn(string $value): bool => !LockoutState::isPermanentLockValue($value),
            ),
        ));
        sort($lockout);

        return $lockout;
    }

    /**
     * A lock value spelled as its instant, as one instant written another way is the same lock.
     */
    private static function instantOf(string $value): string
    {
        try {
            return GeneralizedTime::formatWithFraction(GeneralizedTime::parse($value));
        } catch (InvalidArgumentException) {
            return $value;
        }
    }
}

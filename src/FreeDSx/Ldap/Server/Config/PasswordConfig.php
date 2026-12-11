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

namespace FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\QualityCheck\DefaultPasswordQualityChecker;
use FreeDSx\Ldap\Server\PasswordPolicy\QualityCheck\PasswordQualityCheckerInterface;

/**
 * How passwords are governed and stored, which is server wide even where the policy applied is per entry.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class PasswordConfig
{
    public const DEFAULT_ALLOW_PRE_HASHED_PASSWORDS = false;

    public const DEFAULT_REPORT_ACCOUNT_LOCK = false;

    public const DEFAULT_MAX_PASSWORD_VALUES = 1;

    public const DEFAULT_LAST_SUCCESS_PRECISION = 60;

    private ?PasswordPolicy $policy = null;

    private ?Dn $defaultPolicyDn = null;

    private PasswordStorage $storage;

    private ?PasswordQualityCheckerInterface $qualityChecker = null;

    private bool $reportAccountLock = self::DEFAULT_REPORT_ACCOUNT_LOCK;

    /**
     * @var int<0, max>
     */
    private int $lastSuccessPrecision = self::DEFAULT_LAST_SUCCESS_PRECISION;

    /**
     * @param positive-int $maxPasswordValues
     *
     * @throws InvalidArgumentException when the password value limit is below 1
     */
    public function __construct(
        private PasswordHashLimits $hashLimits = new PasswordHashLimits(),
        private bool $allowPreHashedPasswords = self::DEFAULT_ALLOW_PRE_HASHED_PASSWORDS,
        private int $maxPasswordValues = self::DEFAULT_MAX_PASSWORD_VALUES,
        ?PasswordStorage $storage = null,
    ) {
        self::assertMaxPasswordValues($maxPasswordValues);
        $this->storage = $storage ?? PasswordStorage::argon2id();
    }

    public function __clone()
    {
        $this->hashLimits = clone $this->hashLimits;
    }

    /**
     * In-memory fallback policy applied to users that do not resolve a pwdPolicy entry from the DIT.
     */
    public function getPolicy(): ?PasswordPolicy
    {
        return $this->policy;
    }

    public function setPolicy(?PasswordPolicy $policy): self
    {
        $this->policy = $policy;

        return $this;
    }

    /**
     * DN of the default pwdPolicy entry used when a user has no pwdPolicySubentry pointer.
     */
    public function getDefaultPolicyDn(): ?Dn
    {
        return $this->defaultPolicyDn;
    }

    public function setDefaultPolicyDn(?Dn $dn): self
    {
        $this->defaultPolicyDn = $dn;

        return $this;
    }

    /**
     * The scheme and work factor a new password is encoded with.
     */
    public function getStorage(): PasswordStorage
    {
        return $this->storage;
    }

    public function setStorage(PasswordStorage $storage): self
    {
        $this->storage = $storage;

        return $this;
    }

    /**
     * The most work a verify may ask for, by password length and stored hash; it admits every hash the server makes.
     */
    public function getHashLimits(): PasswordHashLimits
    {
        return $this->hashLimits;
    }

    public function setHashLimits(PasswordHashLimits $limits): self
    {
        $this->hashLimits = $limits;

        return $this;
    }

    /**
     * Whether any writer may store a pre-hashed userPassword value, rather than only administrators and the server.
     */
    public function isAllowPreHashedPasswords(): bool
    {
        return $this->allowPreHashedPasswords;
    }

    public function setAllowPreHashedPasswords(bool $allow): self
    {
        $this->allowPreHashedPasswords = $allow;

        return $this;
    }

    /**
     * Whether a bind refused as locked, idle or outside its validity window reports why in a requested response control.
     */
    public function isReportAccountLock(): bool
    {
        return $this->reportAccountLock;
    }

    public function setReportAccountLock(bool $report): self
    {
        $this->reportAccountLock = $report;

        return $this;
    }

    /**
     * Seconds a stored pwdLastSuccess may trail a successful bind before the bind rewrites it, 0 for every bind.
     *
     * @return int<0, max>
     */
    public function getLastSuccessPrecision(): int
    {
        return $this->lastSuccessPrecision;
    }

    /**
     * @throws InvalidArgumentException when the precision is negative
     */
    public function setLastSuccessPrecision(int $seconds): self
    {
        if ($seconds < 0) {
            throw new InvalidArgumentException('The last success precision must be 0 or more seconds.');
        }
        $this->lastSuccessPrecision = $seconds;

        return $this;
    }

    /**
     * How many userPassword values an entry may hold, counting those under attribute options.
     *
     * @return positive-int
     */
    public function getMaxPasswordValues(): int
    {
        return $this->maxPasswordValues;
    }

    /**
     * @param positive-int $max
     *
     * @throws InvalidArgumentException when the limit is below 1
     */
    public function setMaxPasswordValues(int $max): self
    {
        self::assertMaxPasswordValues($max);
        $this->maxPasswordValues = $max;

        return $this;
    }

    /**
     * Quality check applied to new passwords before they are hashed and stored.
     */
    public function getQualityChecker(): PasswordQualityCheckerInterface
    {
        return $this->qualityChecker ??= new DefaultPasswordQualityChecker();
    }

    public function setQualityChecker(PasswordQualityCheckerInterface $checker): self
    {
        $this->qualityChecker = $checker;

        return $this;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertMaxPasswordValues(int $max): void
    {
        if ($max >= 1) {
            return;
        }

        throw new InvalidArgumentException('The password value limit must be at least 1.');
    }
}

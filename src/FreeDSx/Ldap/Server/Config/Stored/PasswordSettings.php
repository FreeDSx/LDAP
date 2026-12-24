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

namespace FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\PasswordConfig;

/**
 * How passwords may be written and what a bind records and reports.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordSettings
{
    /**
     * @param positive-int $maxPasswordValues
     * @param non-negative-int $lastSuccessPrecision
     *
     * @throws InvalidArgumentException when the value limit is below 1 or the precision is negative
     */
    public function __construct(
        private bool $allowPreHashedPasswords = PasswordConfig::DEFAULT_ALLOW_PRE_HASHED_PASSWORDS,
        private bool $reportAccountLock = PasswordConfig::DEFAULT_REPORT_ACCOUNT_LOCK,
        private int $maxPasswordValues = PasswordConfig::DEFAULT_MAX_PASSWORD_VALUES,
        private int $lastSuccessPrecision = PasswordConfig::DEFAULT_LAST_SUCCESS_PRECISION,
    ) {
        if ($maxPasswordValues < 1) {
            throw new InvalidArgumentException('The password value limit must be at least 1.');
        }
        if ($lastSuccessPrecision < 0) {
            throw new InvalidArgumentException('The last success precision must be 0 or more seconds.');
        }
    }

    /**
     * Whether any writer may store a pre-hashed userPassword value, rather than only administrators and the server.
     */
    public function isAllowPreHashedPasswords(): bool
    {
        return $this->allowPreHashedPasswords;
    }

    /**
     * Whether a bind refused as locked, idle or outside its validity window reports why in a requested response control.
     */
    public function isReportAccountLock(): bool
    {
        return $this->reportAccountLock;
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
     * Seconds a stored pwdLastSuccess may trail a successful bind before the bind rewrites it, 0 for every bind.
     *
     * @return non-negative-int
     */
    public function getLastSuccessPrecision(): int
    {
        return $this->lastSuccessPrecision;
    }
}

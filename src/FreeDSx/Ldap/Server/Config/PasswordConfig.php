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

use FreeDSx\Ldap\Server\PasswordPolicy\QualityCheck\DefaultPasswordQualityChecker;
use FreeDSx\Ldap\Server\PasswordPolicy\QualityCheck\PasswordQualityCheckerInterface;

/**
 * How passwords are checked and stored, which is server wide even where the policy applied is per entry.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class PasswordConfig
{
    private PasswordStorage $storage;

    private ?PasswordQualityCheckerInterface $qualityChecker = null;

    public function __construct(
        private PasswordHashLimits $hashLimits = new PasswordHashLimits(),
        ?PasswordStorage $storage = null,
    ) {
        $this->storage = $storage ?? PasswordStorage::argon2id();
    }

    public function __clone()
    {
        $this->hashLimits = clone $this->hashLimits;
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
}

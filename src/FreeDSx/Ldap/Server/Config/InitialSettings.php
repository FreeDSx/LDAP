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

use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use SensitiveParameter;

/**
 * The values the server's own entries are first stored with, after which the directory owns them.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class InitialSettings
{
    private ?PasswordPolicy $passwordPolicy;

    /**
     * @param ?string $managerPassword Given hashed; a manager without one cannot bind with a password.
     */
    public function __construct(
        #[SensitiveParameter]
        private ?string $managerPassword = null,
    ) {
        $this->passwordPolicy = PasswordPolicy::standard();
    }

    public function getManagerPassword(): ?string
    {
        return $this->managerPassword;
    }

    public function setManagerPassword(
        #[SensitiveParameter]
        ?string $hashedPassword,
    ): self {
        $this->managerPassword = $hashedPassword;

        return $this;
    }

    /**
     * The policy of an entry without one of its own, where null stores none.
     */
    public function getPasswordPolicy(): ?PasswordPolicy
    {
        return $this->passwordPolicy;
    }

    public function setPasswordPolicy(?PasswordPolicy $passwordPolicy): self
    {
        $this->passwordPolicy = $passwordPolicy;

        return $this;
    }
}

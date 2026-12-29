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

namespace FreeDSx\Ldap\Server\Backend\Auth\Authenticator;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;
use SensitiveParameter;

/**
 * Asks an operator's authenticator by name, whatever entry the name resolved to.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CustomEntryAuthenticator implements EntryAuthenticatorInterface
{
    public function __construct(private PasswordAuthenticatableInterface $custom) {}

    public function authenticate(
        string $name,
        #[SensitiveParameter]
        string $password,
    ): AuthenticatedTokenInterface {
        return $this->custom->authenticate(
            $name,
            $password,
        );
    }

    public function authenticateEntry(
        string $name,
        #[SensitiveParameter]
        string $password,
        ?Entry $entry,
    ): AuthenticatedTokenInterface {
        return $this->authenticate(
            $name,
            $password,
        );
    }

    public function verifyDummy(
        #[SensitiveParameter]
        string $password,
        ?PasswordPolicy $policy,
    ): void {
        // The operator's authenticator has already taken the time of its own check.
    }

    public function getSaslIdentity(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity {
        return $this->custom->getSaslIdentity(
            $username,
            $mechanism,
        );
    }
}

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
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use SensitiveParameter;

/**
 * An authenticator for a caller that has already looked up the entry the bind name resolves to.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface EntryAuthenticatorInterface extends PasswordAuthenticatableInterface
{
    /**
     * Authenticate the bind name, given the entry it resolved to or null when it resolved to none.
     *
     * @param ?Entry $entry When null, a refusal leaves standing in for the password check to the caller.
     *
     * @throws OperationException on invalid credentials
     */
    public function authenticateEntry(
        string $name,
        #[SensitiveParameter]
        string $password,
        ?Entry $entry,
    ): AuthenticatedTokenInterface;

    /**
     * Stand in for the password check a refused name without an entry never got, under the policy covering it.
     */
    public function verifyDummy(
        #[SensitiveParameter]
        string $password,
        ?PasswordPolicy $policy,
    ): void;
}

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

namespace FreeDSx\Ldap\Server\Token;

use FreeDSx\Ldap\Protocol\Authorization\AuthzId;

/**
 * The manager super-user, bound by its own entry and password state and bypassing access control.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ManagerToken extends BindToken implements PrivilegedTokenInterface
{
    /**
     * The manager as the identity the token authenticated, keeping its entry pin and any required password change.
     */
    public static function of(AuthenticatedTokenInterface $token): self
    {
        $manager = new self(
            AuthzId::fromDn($token->getResolvedDn()),
            $token->getUsername(),
            $token->getVersion(),
        );
        if ($token->mustChangePassword()) {
            $manager->markMustChangePassword();
        }

        $pin = $token instanceof BindToken
            ? $token->getEntryPin()
            : null;

        if ($pin !== null) {
            $manager->pinToEntry($pin);
        }

        return $manager;
    }
}

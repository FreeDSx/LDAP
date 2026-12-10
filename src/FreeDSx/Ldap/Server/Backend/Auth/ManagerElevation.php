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

namespace FreeDSx\Ldap\Server\Backend\Auth;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Configuration\Directory\Manager\ManagerEntry;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use Throwable;

use function strlen;

/**
 * Makes an identity that authenticated as the manager's entry the privileged manager.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ManagerElevation
{
    private Dn $managerDn;

    public function __construct()
    {
        $this->managerDn = new Dn(ManagerEntry::DN);
    }

    /**
     * @template T of AuthenticatedTokenInterface
     *
     * @param T $token
     * @return T|ManagerToken
     */
    public function elevate(AuthenticatedTokenInterface $token): AuthenticatedTokenInterface
    {
        // An identity acting for another was authorized, not authenticated, as the one it names.
        if ($token->getAuthorizingDn() !== null || !$this->isManager($token->getResolvedDn())) {
            return $token;
        }

        return ManagerToken::of($token);
    }

    public function isManager(Dn $dn): bool
    {
        return $this->managerDn->equals($dn);
    }

    /**
     * Whether a bind name is the manager's DN, as a name that is no DN at all never is.
     */
    public function isManagerName(string $name): bool
    {
        if (strlen($name) > Dn::MAX_LENGTH) {
            return false;
        }

        try {
            return $this->isManager(new Dn($name));
        } catch (Throwable) {
            return false;
        }
    }
}

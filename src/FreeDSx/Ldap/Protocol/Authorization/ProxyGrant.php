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

namespace FreeDSx\Ldap\Protocol\Authorization;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\BindToken;

/**
 * Decides whether an identity holds the grant to act as another (RFC 4370), at a bind and for a session.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ProxyGrant
{
    public function __construct(
        private AccessControlInterface $accessControl,
        private ManagerElevation $elevation,
    ) {}

    public function mayActAsAnother(AuthenticatedTokenInterface $actor): bool
    {
        return $this->accessControl->mayUseControl(
            $actor,
            Control::OID_PROXY_AUTHORIZATION,
        );
    }

    public function covers(
        AuthenticatedTokenInterface $actor,
        Dn $target,
    ): bool {
        try {
            $this->accessControl->authorizeControl(
                $actor,
                $target,
                Control::OID_PROXY_AUTHORIZATION,
            );
        } catch (OperationException) {
            return false;
        }

        return true;
    }

    /**
     * Judged for the acting account at the DN its entry holds now, as that is what the rules name.
     */
    public function stillHolds(
        Dn $actorDn,
        Dn $target,
    ): bool {
        $actor = $this->elevation->elevate(BindToken::fromDn($actorDn->toString()));

        return $this->mayActAsAnother($actor)
            && $this->covers(
                $actor,
                $target,
            );
    }
}

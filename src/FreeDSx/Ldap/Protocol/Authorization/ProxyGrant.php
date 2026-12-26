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
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\EntrylessRight;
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

    /**
     * @throws AccessDeniedException when the actor may act as no one else
     */
    public function assertMayActAsAnother(AuthenticatedTokenInterface $actor): void
    {
        $mayAct = $this->accessControl->mayUseControl(
            $actor,
            Control::OID_PROXY_AUTHORIZATION,
        );

        if ($mayAct) {
            return;
        }

        throw new AccessDeniedException($this->accessControl->ruleBehind(
            EntrylessRight::Control,
            $actor,
            Control::OID_PROXY_AUTHORIZATION,
        ));
    }

    /**
     * @throws AccessDeniedException when the grant does not cover the target
     */
    public function assertCovers(
        AuthenticatedTokenInterface $actor,
        Dn $target,
    ): void {
        try {
            $this->accessControl->authorizeControl(
                $actor,
                $target,
                Control::OID_PROXY_AUTHORIZATION,
            );
        } catch (OperationException $e) {
            if ($e->getCode() !== ResultCode::INSUFFICIENT_ACCESS_RIGHTS) {
                throw $e;
            }

            throw new AccessDeniedException(AccessDeniedException::ruleBehind($e));
        }
    }

    /**
     * Judged for the acting account at the DN its entry holds now, as that is what the rules name.
     *
     * @throws AccessDeniedException when the grant no longer holds for the target
     */
    public function assertStillHolds(
        Dn $actorDn,
        Dn $target,
    ): void {
        $actor = $this->elevation->elevate(BindToken::fromDn($actorDn->toString()));

        $this->assertMayActAsAnother($actor);
        $this->assertCovers(
            $actor,
            $target,
        );
    }
}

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

namespace FreeDSx\Ldap\Server\Session;

use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Treats every session as standing, for a server that checks none.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NoSessionStanding implements SessionStandingInterface
{
    public function pin(TokenInterface $token): void {}

    public function standingOf(TokenInterface $token): SessionStanding
    {
        return SessionStanding::current();
    }

    public function proxiedStandingOf(TokenInterface $token): SessionStanding
    {
        return SessionStanding::current();
    }
}

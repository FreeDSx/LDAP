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

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Decides whether a session's identity still stands as it bound.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface SessionStandingInterface
{
    /**
     * Ties a newly bound identity to the entry at its DN, leaving one with no entry there untracked.
     */
    public function pin(TokenInterface $token): void;

    /**
     * @throws OperationException when the account's stored state cannot be read
     */
    public function standingOf(TokenInterface $token): SessionStanding;

    /**
     * @throws OperationException when the account the session acts as can no longer be used, or its state cannot be read
     */
    public function proxiedStandingOf(TokenInterface $token): SessionStanding;
}

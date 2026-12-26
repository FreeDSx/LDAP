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

namespace FreeDSx\Ldap\Server\AccessControl\Subject;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Matches when the bound DN equals the target entry DN (case-insensitive), never a registered node.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SelfSubjectMatcher implements TargetDependentSubjectInterface
{
    use MatchesBoundIdentity;

    public function matches(
        TokenInterface $token,
        ?Dn $targetDn,
    ): bool {
        if ($token instanceof NodeToken) {
            return false;
        }

        return $this->isBoundIdentity(
            $token,
            $targetDn,
        );
    }
}

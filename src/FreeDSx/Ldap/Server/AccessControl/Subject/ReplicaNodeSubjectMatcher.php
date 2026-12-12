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
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Matches any registered read-only node bound as itself.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ReplicaNodeSubjectMatcher implements TokenDecidedSubjectInterface
{
    public function matches(
        TokenInterface $token,
        ?Dn $targetDn,
    ): bool {
        return $token instanceof NodeToken
            && $token->getNode()->role === NodeRole::ReadOnly;
    }
}

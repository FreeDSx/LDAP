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
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Matches one registered node bound as itself, by its id in any case.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class NodeSubjectMatcher implements TokenDecidedSubjectInterface
{
    public function __construct(private readonly NodeId $id) {}

    public function matches(
        TokenInterface $token,
        ?Dn $targetDn,
    ): bool {
        return $token instanceof NodeToken
            && $token->getNode()->id->toOrigin()->equals($this->id->toOrigin());
    }
}

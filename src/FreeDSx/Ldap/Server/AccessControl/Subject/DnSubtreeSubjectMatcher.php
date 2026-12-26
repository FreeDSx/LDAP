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
use FreeDSx\Ldap\Server\AccessControl\Spelling\DnSpellableInterface;
use FreeDSx\Ldap\Server\AccessControl\Spelling\DnSpellableTrait;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use Throwable;

/**
 * Matches when the bound DN is within a given subtree (case-insensitive), never a registered node.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class DnSubtreeSubjectMatcher implements TokenDecidedSubjectInterface, DnSpellableInterface
{
    use DnSpellableTrait;

    private Dn $subtreeDn;

    public function __construct(string $dn)
    {
        $this->subtreeDn = new Dn($dn);
    }

    public function matches(
        TokenInterface $token,
        ?Dn $targetDn,
    ): bool {
        if (!$token instanceof AuthenticatedTokenInterface || $token instanceof NodeToken) {
            return false;
        }

        try {
            return $token->getResolvedDn()->isDescendantOf($this->subtreeDn);
        } catch (Throwable) {
            return false;
        }
    }

    private function spellableDn(): Dn
    {
        return $this->subtreeDn;
    }

    private function withSpellableDn(Dn $dn): static
    {
        return new self($dn->toString());
    }
}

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

namespace FreeDSx\Ldap\Server\Backend\Storage\Journal\Read;

use FreeDSx\Ldap\Entry\Dn;

/**
 * A base DN plus extent that decides whether a change falls within a consumer's view.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ChangeScope
{
    /**
     * @param list<Dn> $excluded Suffixes whose entries fall outside the scope wherever it extends.
     */
    private function __construct(
        private Dn $baseDn,
        private ScopeType $type,
        private array $excluded = [],
    ) {}

    public static function baseObject(Dn $baseDn): self
    {
        return new self(
            $baseDn,
            ScopeType::BaseObject,
        );
    }

    public static function oneLevel(Dn $baseDn): self
    {
        return new self(
            $baseDn,
            ScopeType::OneLevel,
        );
    }

    public static function wholeSubtree(Dn $baseDn): self
    {
        return new self(
            $baseDn,
            ScopeType::WholeSubtree,
        );
    }

    /**
     * The same scope without the entries at or below any of the suffixes.
     */
    public function without(Dn ...$suffixes): self
    {
        return new self(
            $this->baseDn,
            $this->type,
            [...$this->excluded, ...array_values($suffixes)],
        );
    }

    public function contains(Dn $dn): bool
    {
        $extends = match ($this->type) {
            ScopeType::BaseObject => $dn->normalizedString() === $this->baseDn->normalizedString(),
            ScopeType::OneLevel => $dn->isChildOf($this->baseDn),
            ScopeType::WholeSubtree => $dn->isDescendantOf($this->baseDn),
        };

        return $extends && !$this->isExcluded($dn);
    }

    private function isExcluded(Dn $dn): bool
    {
        foreach ($this->excluded as $suffix) {
            if ($dn->isDescendantOf($suffix)) {
                return true;
            }
        }

        return false;
    }
}

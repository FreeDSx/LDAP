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

namespace FreeDSx\Ldap\Server\AccessControl\Policy\Stored;

use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Target\ExceptTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubjectKind;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\GeneratedEntry;

/**
 * The entries a stored rule reaches for one kind of subject.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class GrantedEntries
{
    public function __construct(
        private Effect $effect,
        private AccessScope $scope,
        private AccessSubjectKind $kind,
    ) {}

    /**
     * The entries as the rule names them.
     */
    public function named(AccessTarget $target): TargetMatcherInterface
    {
        return match (true) {
            $target->isEveryEntry() => Target::any(),
            $target->isSubtree() => Target::subtree($target->getDn()),
            default => Target::dn($target->getDn()),
        };
    }

    /**
     * The entries an operation is decided for.
     */
    public function forOperation(AccessTarget $target): TargetMatcherInterface
    {
        // The monitor entry is for administrators unless a rule names it.
        return $this->effect === Effect::Allow && $target->isEveryEntry()
            ? new ExceptTargetMatcher(GeneratedEntry::Monitor->dn())
            : $this->named($target);
    }

    /**
     * Whether the rule also decides what is asked before there is an entry.
     */
    public function applyWithoutAnEntry(): bool
    {
        if ($this->kind === AccessSubjectKind::Self) {
            return false;
        }

        foreach ($this->scope->targets as $target) {
            if ($target->isEveryEntry()) {
                return true;
            }
        }

        return false;
    }
}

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

namespace FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialMemberSets;

use function strtolower;

use const PHP_INT_MAX;

/**
 * The groups deciding a node's credentials and the DNs its policy names.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WatchedGroups
{
    /**
     * @param array<string, true> $uuids Each group's lowercased entryUUID.
     * @param list<Dn> $named The group and subtree DNs the policy names, existing or not.
     * @param list<string> $nestedBy The member attributes a group is nested through.
     * @param ?CredentialMemberSets $members Who is in the groups, when read.
     * @param bool $joinsOnArrival Whether an entry can join a group by landing at a name with no record on the group.
     * @param int $closedThrough The journal head taken after the groups were read.
     */
    public function __construct(
        private array $uuids = [],
        private array $named = [],
        public array $nestedBy = [],
        public ?CredentialMemberSets $members = null,
        public bool $joinsOnArrival = false,
        public int $closedThrough = PHP_INT_MAX,
    ) {}

    public function withClosedThrough(int $seq): self
    {
        return new self(
            $this->uuids,
            $this->named,
            $this->nestedBy,
            $this->members,
            $this->joinsOnArrival,
            $seq,
        );
    }

    public function isEmpty(): bool
    {
        return $this->uuids === [] && $this->named === [] && $this->nestedBy === [];
    }

    public function isWatched(string $entryUuid): bool
    {
        return isset($this->uuids[strtolower($entryUuid)]);
    }

    public function isNamed(Dn $dn): bool
    {
        foreach ($this->named as $named) {
            if ($named->equals($dn)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a named DN lies at or below the DN.
     */
    public function isNamedWithin(Dn $dn): bool
    {
        foreach ($this->named as $named) {
            if ($named->isDescendantOf($dn)) {
                return true;
            }
        }

        return false;
    }
}

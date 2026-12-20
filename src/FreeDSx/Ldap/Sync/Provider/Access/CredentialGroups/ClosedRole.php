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

use function array_unique;
use function array_values;

/**
 * The groups one kind of policy group reaches and who is in them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ClosedRole
{
    /**
     * @param array<string, true> $groups The lowercased entryUUID of each group reached.
     * @param array<string, true> $members The lowercased entryUUID of each entry in them.
     * @param list<string> $nestedBy The member attributes a group is nested through.
     * @param bool $hasParked Whether a group reached names a member that is not stored yet.
     */
    public function __construct(
        public array $groups = [],
        public array $members = [],
        public array $nestedBy = [],
        public bool $hasParked = false,
    ) {}

    public function with(self $other): self
    {
        return new self(
            $this->groups + $other->groups,
            $this->members + $other->members,
            array_values(array_unique([
                ...$this->nestedBy,
                ...$other->nestedBy,
            ])),
            $this->hasParked || $other->hasParked,
        );
    }
}

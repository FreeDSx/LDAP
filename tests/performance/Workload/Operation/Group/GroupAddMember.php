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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation\Group;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\SubstitutingOperationInterface;

/**
 * Adds a spare seeded entry to the worker's group.
 */
final readonly class GroupAddMember implements SubstitutingOperationInterface
{
    public function __construct(
        private GroupMembers $members,
    ) {}

    public static function name(): string
    {
        return 'group-add-member';
    }

    public static function flags(): array
    {
        return [OperationFlag::NeedsGroups];
    }

    public static function create(OperationContext $context): self
    {
        return new self($context->groupMembers);
    }

    /**
     * Removes a member instead once no spare is left, or resets the group when none was added either.
     */
    public function effectiveName(): string
    {
        if ($this->members->hasSpare()) {
            return self::name();
        }

        return $this->members->hasAdded()
            ? GroupDelMember::name()
            : GroupReset::name();
    }

    public function run(LdapClient $client): int
    {
        $dn = $this->members->drawSpare();
        $client->send(Operations::modify(
            $this->members->dn(),
            Change::add(
                'member',
                $dn,
            ),
        ));
        $this->members->markAdded($dn);

        return 0;
    }
}

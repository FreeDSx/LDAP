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
 * Removes a member this worker added from its group.
 */
final readonly class GroupDelMember implements SubstitutingOperationInterface
{
    public function __construct(
        private GroupMembers $members,
    ) {}

    public static function name(): string
    {
        return 'group-del-member';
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
     * Adds a member instead once none was added, or resets the group when no spare is left either.
     */
    public function effectiveName(): string
    {
        if ($this->members->hasAdded()) {
            return self::name();
        }

        return $this->members->hasSpare()
            ? GroupAddMember::name()
            : GroupReset::name();
    }

    public function run(LdapClient $client): int
    {
        $dn = $this->members->drawAdded();
        $client->send(Operations::modify(
            $this->members->dn(),
            Change::delete(
                'member',
                $dn,
            ),
        ));
        $this->members->markRemoved($dn);

        return 0;
    }
}

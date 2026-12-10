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
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;

/**
 * Replaces the worker's group membership with the members it was seeded holding.
 */
final readonly class GroupReset implements OperationInterface
{
    public function __construct(
        private GroupMembers $members,
    ) {}

    public static function name(): string
    {
        return 'group-reset';
    }

    public static function flags(): array
    {
        return [OperationFlag::NeedsGroups];
    }

    public static function create(OperationContext $context): self
    {
        return new self($context->groupMembers);
    }

    public function run(LdapClient $client): int
    {
        $client->send(Operations::modify(
            $this->members->dn(),
            Change::replace(
                'member',
                ...$this->members->seeded(),
            ),
        ));
        $this->members->reset();

        return 0;
    }
}

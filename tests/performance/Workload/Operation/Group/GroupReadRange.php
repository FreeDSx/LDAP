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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;

/**
 * Reads the worker's group membership one ranged slice per op, starting over once the last slice is read.
 */
final class GroupReadRange implements OperationInterface
{
    /**
     * Where the next membership slice starts, letting an op read one slice rather than the whole group.
     */
    private int $rangeAt = 0;

    public function __construct(
        private readonly GroupMembers $members,
    ) {}

    public static function name(): string
    {
        return 'group-read-range';
    }

    public static function flags(): array
    {
        return [
            OperationFlag::ReturnsEntries,
            OperationFlag::NeedsGroups,
        ];
    }

    public static function create(OperationContext $context): self
    {
        return new self($context->groupMembers);
    }

    public function run(LdapClient $client): int
    {
        $held = $this->memberAttribute($client->read(
            $this->members->dn(),
            [sprintf(
                'member;range=%d-*',
                $this->rangeAt,
            )],
        ));

        $values = count($held?->getValues() ?? []);

        $this->rangeAt = $this->hasMore($held)
            ? $this->rangeAt + $values
            : 0;

        return $values;
    }

    /**
     * Named to the end, or named plainly, means nothing is left behind it.
     */
    private function hasMore(?Attribute $held): bool
    {
        if ($held === null || $held->getDescription() === 'member') {
            return false;
        }

        return !str_ends_with(
            $held->getDescription(),
            '-*',
        );
    }

    private function memberAttribute(?Entry $entry): ?Attribute
    {
        $held = null;

        foreach ($entry?->getAttributes() ?? [] as $attribute) {
            if (Attribute::normalizeName($attribute->getDescription()) === 'member') {
                $held = $attribute;
            }
        }

        return $held;
    }
}

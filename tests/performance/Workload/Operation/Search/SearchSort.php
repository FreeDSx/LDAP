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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search;

use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\LdapClient;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;

/**
 * Server-side sort over a selective subset (a realistic sorted search filters first), size-limited to a display page.
 */
final readonly class SearchSort implements OperationInterface
{
    public function __construct(
        private SearchRequests $searches,
        private EntryCounter $counter,
    ) {}

    public static function name(): string
    {
        return 'search-sort';
    }

    public static function flags(): array
    {
        return [OperationFlag::ReturnsEntries];
    }

    public static function create(OperationContext $context): self
    {
        return new self(
            $context->searches,
            $context->counter,
        );
    }

    public function run(LdapClient $client): int
    {
        return $this->counter->count(
            $client,
            $this->searches->limitSortSize($this->searches->subtree($this->searches->valueFilter())),
            Controls::sort($this->searches->surnameSortKey()),
        );
    }
}

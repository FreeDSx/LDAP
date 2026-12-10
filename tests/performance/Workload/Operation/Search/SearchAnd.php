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

use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Search\Filters;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\SeedPicks;

/**
 * Composed AND with a broad leaf and a selective leaf; streams off the selective leaf, then PHP-verifies the rest.
 */
final readonly class SearchAnd implements OperationInterface
{
    public function __construct(
        private SearchRequests $searches,
        private EntryCounter $counter,
        private SeedPicks $picks,
    ) {}

    public static function name(): string
    {
        return 'search-and';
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
            $context->picks,
        );
    }

    public function run(LdapClient $client): int
    {
        $filter = Filters::and(
            Filters::equal(
                'objectClass',
                'inetOrgPerson',
            ),
            $this->picks->equalityFilter(),
        );

        return $this->counter->count(
            $client,
            $this->searches->subtree($filter),
        );
    }
}

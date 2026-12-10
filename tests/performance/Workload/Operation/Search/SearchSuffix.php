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
 * A subtree search on the final substring of a seeded entry's name.
 */
final readonly class SearchSuffix implements OperationInterface
{
    public function __construct(
        private SearchRequests $searches,
        private EntryCounter $counter,
        private SeedPicks $picks,
        private int $seedEntries,
    ) {}

    public static function name(): string
    {
        return 'search-suffix';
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
            $context->config->seed->entries,
        );
    }

    public function run(LdapClient $client): int
    {
        $suffix = $this->seedEntries > 0
            ? "d-{$this->picks->seedIndex()}"
            : 'e';

        return $this->counter->count(
            $client,
            $this->searches->subtree(Filters::endsWith(
                'cn',
                $suffix,
            )),
        );
    }
}

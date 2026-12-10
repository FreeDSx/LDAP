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

/**
 * A subtree search on a substring of the seeded entries' names.
 */
final readonly class SearchSubstr implements OperationInterface
{
    public function __construct(
        private SearchRequests $searches,
        private EntryCounter $counter,
        private int $seedEntries,
    ) {}

    public static function name(): string
    {
        return 'search-substr';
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
            $context->config->seed->entries,
        );
    }

    public function run(LdapClient $client): int
    {
        $value = $this->seedEntries >= 100
            ? (string) mt_rand(
                100,
                $this->seedEntries,
            )
            : 'eed';

        return $this->counter->count(
            $client,
            $this->searches->subtree(Filters::contains(
                'cn',
                $value,
            )),
        );
    }
}

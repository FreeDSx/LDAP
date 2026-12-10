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
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;

/**
 * Fetches one page of a paged (RFC 2696) search per op, sized by the shared size limit to match a one-shot search.
 */
final readonly class SearchPaged implements OperationInterface
{
    public function __construct(
        private SearchRequests $searches,
        private PagedWalk $walk,
    ) {}

    public static function name(): string
    {
        return 'search-paged';
    }

    public static function flags(): array
    {
        return [OperationFlag::ReturnsEntries];
    }

    public static function create(OperationContext $context): self
    {
        return new self(
            $context->searches,
            new PagedWalk(),
        );
    }

    public function run(LdapClient $client): int
    {
        if ($this->walk->isExhausted()) {
            $this->walk->start($client->paging(
                $this->searches->subtree($this->searches->valueFilter()),
                $this->searches->pageSize(),
            ));
        }

        return $this->walk->nextPage();
    }
}

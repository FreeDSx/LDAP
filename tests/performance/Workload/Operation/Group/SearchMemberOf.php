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

use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\PagedWalk;

/**
 * Pages through the entries naming the worker's group in memberOf, one page per op.
 */
final readonly class SearchMemberOf implements OperationInterface
{
    /**
     * Values per membership page, matching the server's default cap so a page and a range slice are the same size.
     */
    private const MEMBERSHIP_PAGE = 1500;

    public function __construct(
        private GroupMembers $members,
        private PagedWalk $walk,
        private string $baseDn,
    ) {}

    public static function name(): string
    {
        return 'search-memberof';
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
        return new self(
            $context->groupMembers,
            new PagedWalk(),
            $context->config->directory->baseDn,
        );
    }

    public function run(LdapClient $client): int
    {
        if ($this->walk->isExhausted()) {
            $this->walk->start($client->paging(
                $this->membershipSearch(),
                self::MEMBERSHIP_PAGE,
            ));
        }

        return $this->walk->nextPage();
    }

    /**
     * Names no attribute, since a membership is the DNs, which is all ranging the group's own values gives.
     */
    private function membershipSearch(): SearchRequest
    {
        return Operations::search(
            Filters::equal(
                'memberOf',
                $this->members->dn(),
            ),
            SearchRequest::ATTRIBUTES_NONE,
        )
            ->base($this->baseDn)
            ->useSubtreeScope();
    }
}

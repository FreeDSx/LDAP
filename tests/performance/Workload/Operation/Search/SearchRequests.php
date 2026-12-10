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

use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use Tests\Performance\FreeDSx\Ldap\Config;

/**
 * Builds the search requests the ops send, shaped by the configured search settings.
 */
final readonly class SearchRequests
{
    public function __construct(
        private Config $config,
    ) {}

    /**
     * Builds a search request, applying the configured attribute selection so the return path can be varied.
     */
    public function request(FilterInterface $filter): SearchRequest
    {
        $request = Operations::search($filter);
        $attributes = $this->config->search->attributes;

        if ($attributes !== null && strcasecmp($attributes, 'ALL') !== 0) {
            $request->select(...array_map(
                'trim',
                explode(
                    ',',
                    $attributes,
                ),
            ));
        }

        if ($this->config->search->attributesOnly) {
            $request->setAttributesOnly(true);
        }

        return $request;
    }

    public function subtree(FilterInterface $filter): SearchRequest
    {
        return $this->request($filter)
            ->base($this->config->directory->baseDn)
            ->useSubtreeScope();
    }

    /**
     * Applies the shared search size limit so list and sub cap at the same count for an apples-to-apples comparison.
     */
    public function limitSize(SearchRequest $request): SearchRequest
    {
        if ($this->config->search->sizeLimit > 0) {
            $request->sizeLimit($this->config->search->sizeLimit);
        }

        return $request;
    }

    /**
     * Applies the sorted-search size limit, keeping a sorted search to a display page.
     */
    public function limitSortSize(SearchRequest $request): SearchRequest
    {
        if ($this->config->search->sortSizeLimit > 0) {
            $request->sizeLimit($this->config->search->sortSizeLimit);
        }

        return $request;
    }

    /**
     * The shared search size limit as a page size, or null for the client's own.
     */
    public function pageSize(): ?int
    {
        return $this->config->search->sizeLimit > 0
            ? $this->config->search->sizeLimit
            : null;
    }

    public function valueFilter(): FilterInterface
    {
        if ($this->config->seed->entries < 1) {
            return Filters::present('cn');
        }

        return Filters::startsWith(
            'cn',
            $this->config->search->value,
        );
    }

    public function surnameSortKey(): SortKey
    {
        return new SortKey(
            'sn',
            orderingRule: $this->config->search->sortOrderingRule,
        );
    }
}

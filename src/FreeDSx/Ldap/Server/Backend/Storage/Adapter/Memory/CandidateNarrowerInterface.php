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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Search\Filter\FilterInterface;

/**
 * Narrows the entries an in-memory list walks before its filter is evaluated.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface CandidateNarrowerInterface
{
    /**
     * Candidate normalised DNs in ascending entry-key order, or null when the filter requires a full scan.
     *
     * @return list<string>|null
     */
    public function narrow(
        FilterInterface $filter,
        MemoryDataset $dataset,
    ): ?array;
}

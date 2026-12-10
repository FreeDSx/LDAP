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
 * Leaves every list to walk the full scope.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NoCandidateNarrowing implements CandidateNarrowerInterface
{
    public function narrow(
        FilterInterface $filter,
        MemoryDataset $dataset,
    ): ?array {
        return null;
    }
}

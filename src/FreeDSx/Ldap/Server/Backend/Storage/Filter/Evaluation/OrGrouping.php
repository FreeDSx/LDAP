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

namespace FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation;

use FreeDSx\Ldap\Search\Filter\FilterInterface;

/**
 * An OR's equality items merged into one set of canonical keys per description, beside the children left to evaluate.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OrGrouping
{
    /**
     * @param array<string, array<int|string, true>> $keySets
     * @param array<FilterInterface> $ungrouped
     */
    public function __construct(
        public array $keySets,
        public array $ungrouped,
    ) {}
}

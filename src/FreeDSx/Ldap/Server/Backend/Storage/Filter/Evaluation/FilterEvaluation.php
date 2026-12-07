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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;

/**
 * One entry evaluated against one filter.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class FilterEvaluation
{
    /**
     * The values each asserted description selects from the entry.
     *
     * @var array<string, list<string>>
     */
    public array $values = [];

    /**
     * The canonical keys of those values under each asserted description's equality rule.
     *
     * @var array<string, array<int|string, true>>
     */
    public array $keys = [];

    /**
     * Every RDN component of the entry's DN, parsed once for all the DN matches a filter holds.
     *
     * @var list<Rdn>|null
     */
    public ?array $dnComponents = null;

    public function __construct(
        public readonly Entry $entry,
        public readonly FilterPlan $plan,
    ) {}
}

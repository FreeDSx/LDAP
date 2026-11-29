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

use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use Closure;

/**
 * What a filter's items need for every entry it is evaluated against.
 *
 * Note: This is its own object so each evaluation shares it (where an array read out of a WeakMap would be a copy).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class FilterPlan
{
    /**
     * Whether each presence item's description is recognized, by object id.
     *
     * @var array<int, bool>
     */
    public array $recognized = [];

    /**
     * Each equality item's canonical key by object id, true when its rule has no key, or false when it is Undefined.
     *
     * @var array<int, string|bool>
     */
    public array $equalities = [];

    /**
     * The equality rule of each asserted description, shared by every item naming it.
     *
     * @var array<string, MatchingRuleComparatorInterface>
     */
    public array $equalityRules = [];

    /**
     * Each substring item's rule and assertion by object id, its rule OID until first needed, or false when it is Undefined.
     *
     * @var array<int, PreparedSubstring|string|false>
     */
    public array $substrings = [];

    /**
     * Each ordered item's comparator by object id, true until first needed, or false when it is Undefined.
     *
     * @var array<int, MatchingRuleComparatorInterface|bool>
     */
    public array $orderings = [];

    /**
     * Each extensible match item's matcher by object id, or false when it is Undefined.
     *
     * @var array<int, (Closure(string, string): bool)|false>
     */
    public array $matchers = [];

    /**
     * Each OR's equality items merged per description by the OR's object id, or false until it is grouped.
     *
     * @var array<int, OrGrouping|false>
     */
    public array $orGroups = [];
}

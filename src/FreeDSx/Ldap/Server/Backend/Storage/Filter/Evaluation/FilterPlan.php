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
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;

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
     * Each equality item's key by object id, else true, its rule once tested, its prepared form; false if Undefined.
     *
     * @var array<int, string|bool|MatchingRuleComparatorInterface|PreparedAssertionInterface>
     */
    public array $equalities = [];

    /**
     * The equality rule of each asserted description, shared by every item naming it.
     *
     * @var array<string, MatchingRuleComparatorInterface>
     */
    public array $equalityRules = [];

    /**
     * Each substring item by object id: rule OID, its rule once tested, then its prepared form; false if Undefined.
     *
     * @var array<int, PreparedSubstringInterface|MatchingRuleComparatorInterface|string|false>
     */
    public array $substrings = [];

    /**
     * Each ordered item by object id: true, then its rule once tested, then its prepared form; false when Undefined.
     *
     * @var array<int, PreparedAssertionInterface|MatchingRuleComparatorInterface|bool>
     */
    public array $orderings = [];

    /**
     * Each extensible item by object id: its rule, the rule marked tested, then its prepared form; false if Undefined.
     *
     * @var array<int, PreparedAssertionInterface|ExtensibleRule|false>
     */
    public array $matchers = [];

    /**
     * Each OR's equality items merged per description by the OR's object id, or false until it is grouped.
     *
     * @var array<int, OrGrouping|false>
     */
    public array $orGroups = [];
}

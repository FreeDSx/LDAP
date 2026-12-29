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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Limit;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Config\Stored\Limit\StoredSearchLimitRule;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleName;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;
use FreeDSx\Ldap\Server\SearchLimits;

/**
 * A search limit rule as the entry the directory stores it in.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LimitRuleEntry
{
    public const OBJECT_CLASS = 'freeDSxLimitRule';

    /**
     * Whether an entry at the DN is a search limit rule.
     */
    public static function isRule(Dn $dn): bool
    {
        return $dn->isChildOf(ConfigDn::Limits->dn());
    }

    public static function build(StoredSearchLimitRule $rule): Entry
    {
        return Entry::fromArray(
            RuleName::toDn(
                $rule->name,
                ConfigDn::Limits,
            )->toString(),
            RuleAttributes::distinct([
                ...RuleAttributes::heading(
                    self::OBJECT_CLASS,
                    $rule->name,
                    $rule->order,
                    $rule->description,
                ),
                ...RuleSubjectAttributes::of($rule->subjects),
                ...SearchCapAttributes::of($rule->limits),
            ]),
        );
    }

    /**
     * @throws InvalidArgumentException when any part of the entry is unknown, malformed or missing
     */
    public static function read(Entry $entry): StoredSearchLimitRule
    {
        RuleAttributes::assertRule(
            $entry,
            self::OBJECT_CLASS,
            SearchCapAttributes::names(),
        );
        $values = new SettingValues($entry);

        return new StoredSearchLimitRule(
            RuleName::of($entry),
            RuleAttributes::orderOf($values),
            RuleSubjectAttributes::read($values),
            new SearchLimits(...SearchCapAttributes::read($values)),
            $values->all(AttributeTypeOid::NAME_DESCRIPTION)[0] ?? null,
        );
    }
}

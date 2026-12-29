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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\Access\PresetScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;

use function array_column;
use function in_array;

/**
 * Writes an access rule as the attributes of the entry the directory stores it in.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessRuleAttributes
{
    private const DN_VALUED = [
        AccessRuleEntry::ENTRY,
        AccessRuleEntry::SUBTREE,
    ];

    /**
     * @return array<string, list<string>> The values of each attribute the rule needs.
     */
    public static function of(StoredAccessRule $rule): array
    {
        $effect = $rule->isAllow()
            ? AccessRuleEntry::ALLOW
            : AccessRuleEntry::DENY;

        return RuleAttributes::distinct(
            [
                ...RuleAttributes::heading(
                    AccessRuleEntry::OBJECT_CLASS,
                    $rule->name,
                    $rule->order,
                    $rule->description,
                ),
                AccessRuleEntry::EFFECT => [$effect],
                ...RuleSubjectAttributes::of($rule->subjects),
                ...self::scope($rule->scope),
            ],
            self::DN_VALUED,
        );
    }

    /**
     * @return array<string, list<string>>
     */
    private static function scope(AccessScope|PresetScope $scope): array
    {
        $targets = self::targets($scope->targets);

        if ($scope instanceof PresetScope) {
            return [
                AccessRuleEntry::PRESET => array_column(
                    $scope->presets,
                    'value',
                ),
                ...$targets,
            ];
        }

        $isExtended = in_array(
            AccessRight::Extended,
            $scope->rights,
            true,
        );
        $oidAttribute = $isExtended
            ? AccessRuleEntry::EXTENDED_OID
            : AccessRuleEntry::CONTROL_OID;

        return [
            AccessRuleEntry::RIGHT => array_column(
                $scope->rights,
                'value',
            ),
            ...$targets,
            AccessRuleEntry::ATTRIBUTE => $scope->attributes,
            $oidAttribute => $scope->oids,
        ];
    }

    /**
     * @param list<AccessTarget> $targets
     *
     * @return array<string, list<string>>
     */
    private static function targets(array $targets): array
    {
        $attributes = [];

        foreach ($targets as $target) {
            if ($target->isEveryEntry()) {
                $attributes[AccessRuleEntry::EVERY_ENTRY] = [SettingValues::fromBoolean(true)];

                continue;
            }

            $attribute = $target->isSubtree()
                ? AccessRuleEntry::SUBTREE
                : AccessRuleEntry::ENTRY;
            $attributes[$attribute][] = $target->getDn();
        }

        return $attributes;
    }
}

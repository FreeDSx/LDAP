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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubjectKind;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\Access\PresetScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;

use function array_column;
use function array_filter;
use function array_values;
use function in_array;
use function strtolower;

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
        AccessRuleEntry::USER,
        AccessRuleEntry::USER_SUBTREE,
        AccessRuleEntry::GROUP,
        AccessRuleEntry::ENTRY,
        AccessRuleEntry::SUBTREE,
    ];

    /**
     * @return array<string, list<string>> The values of each attribute the rule needs.
     */
    public static function of(StoredAccessRule $rule): array
    {
        $attributes = [
            AttributeTypeOid::NAME_OBJECT_CLASS => [
                ObjectClassOid::NAME_TOP,
                ObjectClassOid::NAME_FREEDSX_SERVER_CONFIG,
                AccessRuleEntry::OBJECT_CLASS,
            ],
            AttributeTypeOid::NAME_CN => [$rule->name],
            AttributeTypeOid::NAME_DESCRIPTION => $rule->description === null
                ? []
                : [$rule->description],
            AccessRuleEntry::ORDER => [(string) $rule->order],
            AccessRuleEntry::EFFECT => [
                $rule->isAllow()
                    ? AccessRuleEntry::ALLOW
                    : AccessRuleEntry::DENY,
            ],
            ...self::subjects($rule->subjects),
            ...self::scope($rule->scope),
        ];

        $distinct = [];

        foreach ($attributes as $attribute => $values) {
            $distinct[$attribute] = self::distinct(
                $values,
                areDNs: in_array(
                    $attribute,
                    self::DN_VALUED,
                    true,
                ),
            );
        }

        return array_filter(
            $distinct,
            static fn(array $values): bool => $values !== [],
        );
    }

    /**
     * @param list<string> $values
     *
     * @return list<string> The values without any the schema would take for one already there.
     */
    private static function distinct(
        array $values,
        bool $areDNs,
    ): array {
        $distinct = [];

        foreach ($values as $value) {
            $key = $areDNs
                ? (new Dn($value))->normalizedString()
                : strtolower($value);
            $distinct[$key] ??= $value;
        }

        return array_values($distinct);
    }

    /**
     * @param list<AccessSubject> $subjects
     *
     * @return array<string, list<string>>
     */
    private static function subjects(array $subjects): array
    {
        $attributes = [];

        foreach ($subjects as $subject) {
            $kind = $subject->getKind();
            $attribute = match ($kind) {
                AccessSubjectKind::User => AccessRuleEntry::USER,
                AccessSubjectKind::UserSubtree => AccessRuleEntry::USER_SUBTREE,
                AccessSubjectKind::Group => AccessRuleEntry::GROUP,
                AccessSubjectKind::Node => AccessRuleEntry::NODE,
                default => AccessRuleEntry::IDENTITY,
            };
            $attributes[$attribute][] = $attribute === AccessRuleEntry::IDENTITY
                ? $kind->value
                : $subject->getValue();

            if ($kind === AccessSubjectKind::Group) {
                $attributes[AccessRuleEntry::MEMBER_ATTRIBUTE] = [$subject->getMemberAttribute()];
            }
        }

        return $attributes;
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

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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessPreset;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\Access\PresetScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleName;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;

use function array_column;
use function array_map;
use function sprintf;

/**
 * An access rule as the entry the directory stores it in.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessRuleEntry
{
    public const OBJECT_CLASS = 'freeDSxAccessRule';

    public const EFFECT = 'freeDSxRuleEffect';

    public const RIGHT = 'freeDSxAccessRight';

    public const PRESET = 'freeDSxAccessPreset';

    public const ENTRY = 'freeDSxAccessEntry';

    public const SUBTREE = 'freeDSxAccessSubtree';

    public const EVERY_ENTRY = 'freeDSxAccessEveryEntry';

    public const ATTRIBUTE = 'freeDSxAccessAttribute';

    public const CONTROL_OID = 'freeDSxAccessControlOid';

    public const EXTENDED_OID = 'freeDSxAccessExtendedOid';

    public const ALLOW = 'allow';

    public const DENY = 'deny';

    private const PARTS = [
        self::EFFECT,
        self::RIGHT,
        self::PRESET,
        self::ENTRY,
        self::SUBTREE,
        self::EVERY_ENTRY,
        self::ATTRIBUTE,
        self::CONTROL_OID,
        self::EXTENDED_OID,
    ];

    /**
     * Whether an entry at the DN is an access rule.
     */
    public static function isRule(Dn $dn): bool
    {
        return $dn->isChildOf(ConfigDn::Access->dn());
    }

    /**
     * Whether the entry says that it allows, even when the rest of it cannot be read.
     */
    public static function isAllow(Entry $entry): bool
    {
        try {
            return self::effectOf(new SettingValues($entry)) === Effect::Allow;
        } catch (InvalidArgumentException) {
            return false;
        }
    }

    public static function dnOf(StoredAccessRule $rule): Dn
    {
        return RuleName::toDn(
            $rule->name,
            ConfigDn::Access,
        );
    }

    public static function build(StoredAccessRule $rule): Entry
    {
        return Entry::fromArray(
            self::dnOf($rule)->toString(),
            AccessRuleAttributes::of($rule),
        );
    }

    /**
     * @throws InvalidArgumentException when any part of the entry is unknown, malformed or missing
     */
    public static function read(Entry $entry): StoredAccessRule
    {
        RuleAttributes::assertRule(
            $entry,
            self::OBJECT_CLASS,
            self::PARTS,
        );
        $values = new SettingValues($entry);

        return new StoredAccessRule(
            RuleName::of($entry),
            RuleAttributes::orderOf($values),
            self::effectOf($values),
            RuleSubjectAttributes::read($values),
            $values->all(self::PRESET) === []
                ? self::rightsOf($values)
                : self::presetsOf($values),
            $values->all(AttributeTypeOid::NAME_DESCRIPTION)[0] ?? null,
        );
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function effectOf(SettingValues $values): Effect
    {
        $effect = $values->word(
            self::EFFECT,
            [self::ALLOW, self::DENY],
        );

        return match ($effect) {
            self::ALLOW => Effect::Allow,
            self::DENY => Effect::Deny,
            default => RuleAttributes::failMissing(self::EFFECT),
        };
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function presetsOf(SettingValues $values): PresetScope
    {
        foreach ([self::RIGHT, self::ATTRIBUTE, self::CONTROL_OID, self::EXTENDED_OID] as $attribute) {
            if ($values->all($attribute) !== []) {
                throw new InvalidArgumentException(sprintf(
                    'The attribute "%s" does not go with a preset.',
                    $attribute,
                ));
            }
        }

        $presets = $values->words(
            self::PRESET,
            array_column(
                AccessPreset::cases(),
                'value',
            ),
        );

        return new PresetScope(
            array_map(
                AccessPreset::from(...),
                $presets,
            ),
            self::targetsOf($values),
        );
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function rightsOf(SettingValues $values): AccessScope
    {
        $rights = array_map(
            AccessRight::from(...),
            $values->words(
                self::RIGHT,
                array_column(
                    AccessRight::cases(),
                    'value',
                ),
            ),
        );

        return new AccessScope(
            $rights,
            self::targetsOf($values),
            $values->all(self::ATTRIBUTE),
            self::oidsOf(
                $values,
                $rights,
            ),
        );
    }

    /**
     * @param list<AccessRight> $rights
     *
     * @return list<string>
     *
     * @throws InvalidArgumentException
     */
    private static function oidsOf(
        SettingValues $values,
        array $rights,
    ): array {
        $taken = match ($rights) {
            [AccessRight::Control] => self::CONTROL_OID,
            [AccessRight::Extended] => self::EXTENDED_OID,
            default => null,
        };

        foreach ([self::CONTROL_OID, self::EXTENDED_OID] as $attribute) {
            if ($attribute !== $taken && $values->all($attribute) !== []) {
                throw new InvalidArgumentException(sprintf(
                    'The attribute "%s" does not go with the rights of the rule.',
                    $attribute,
                ));
            }
        }

        return $taken === null
            ? []
            : $values->all($taken);
    }

    /**
     * @return list<AccessTarget>
     *
     * @throws InvalidArgumentException
     */
    private static function targetsOf(SettingValues $values): array
    {
        $named = [
            ...array_map(
                AccessTarget::entry(...),
                $values->all(self::ENTRY),
            ),
            ...array_map(
                AccessTarget::subtree(...),
                $values->all(self::SUBTREE),
            ),
        ];

        return $values->boolean(self::EVERY_ENTRY) === true
            ? [
                AccessTarget::everyEntry(),
                ...$named,
            ]
            : $named;
    }
}

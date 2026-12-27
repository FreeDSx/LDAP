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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessPreset;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubjectKind;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\Access\PresetScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;

use function array_column;
use function array_map;
use function count;
use function in_array;
use function sprintf;
use function str_starts_with;
use function strtolower;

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

    public const ORDER = 'freeDSxRuleOrder';

    public const EFFECT = 'freeDSxRuleEffect';

    public const IDENTITY = 'freeDSxSubjectIdentity';

    public const USER = 'freeDSxSubjectUser';

    public const USER_SUBTREE = 'freeDSxSubjectUserSubtree';

    public const GROUP = 'freeDSxSubjectGroup';

    public const NODE = 'freeDSxSubjectNode';

    public const MEMBER_ATTRIBUTE = 'freeDSxSubjectMemberAttribute';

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
        self::ORDER,
        self::EFFECT,
        self::IDENTITY,
        self::USER,
        self::USER_SUBTREE,
        self::GROUP,
        self::NODE,
        self::MEMBER_ATTRIBUTE,
        self::RIGHT,
        self::PRESET,
        self::ENTRY,
        self::SUBTREE,
        self::EVERY_ENTRY,
        self::ATTRIBUTE,
        self::CONTROL_OID,
        self::EXTENDED_OID,
    ];

    // A later version's parts share the prefix.
    private const PART_PREFIX = 'freedsx';

    private const IDENTITIES = [
        AccessSubjectKind::Anyone,
        AccessSubjectKind::Anonymous,
        AccessSubjectKind::Authenticated,
        AccessSubjectKind::Self,
        AccessSubjectKind::Administrators,
        AccessSubjectKind::Replicas,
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
        return new Dn('cn=' . Rdn::escape($rule->name) . ',' . ConfigDn::Access->value);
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
        self::assertKnownParts(...$entry->getAttributes());
        $classes = $entry->get(AttributeTypeOid::NAME_OBJECT_CLASS);

        if ($classes?->has(self::OBJECT_CLASS, caseSensitive: false) !== true) {
            throw new InvalidArgumentException(sprintf(
                'An access rule must be of the class "%s".',
                self::OBJECT_CLASS,
            ));
        }

        $values = new SettingValues($entry);

        return new StoredAccessRule(
            self::nameOf($entry),
            $values->nonNegativeInteger(self::ORDER) ?? self::failMissing(self::ORDER),
            self::effectOf($values),
            self::subjectsOf($values),
            $values->all(self::PRESET) === []
                ? self::rightsOf($values)
                : self::presetsOf($values),
            $values->all(AttributeTypeOid::NAME_DESCRIPTION)[0] ?? null,
        );
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertKnownParts(Attribute ...$attributes): void
    {
        $known = array_map(
            strtolower(...),
            self::PARTS,
        );

        foreach ($attributes as $attribute) {
            $name = strtolower($attribute->getName());

            if (!str_starts_with($name, self::PART_PREFIX)) {
                continue;
            }

            if ($attribute->hasOptions() || !in_array($name, $known, true)) {
                throw new InvalidArgumentException(sprintf(
                    'An access rule cannot hold the attribute "%s".',
                    $attribute->getDescription(),
                ));
            }
        }
    }

    /**
     * @throws InvalidArgumentException when the entry holds another name beside the one in its DN
     */
    private static function nameOf(Entry $entry): string
    {
        $names = (new SettingValues($entry))->all(AttributeTypeOid::NAME_CN);
        $rdn = $entry->getDn()->getRdn();
        $isNamedByCn = !$rdn->isMultivalued()
            && strtolower($rdn->getName()) === AttributeTypeOid::NAME_CN;

        if ($isNamedByCn && count($names) === 1) {
            return $names[0];
        }

        throw new InvalidArgumentException('An access rule must have one name, the "cn" in its DN.');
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
            default => self::failMissing(self::EFFECT),
        };
    }

    /**
     * @return list<AccessSubject>
     *
     * @throws InvalidArgumentException
     */
    private static function subjectsOf(SettingValues $values): array
    {
        $identities = $values->words(
            self::IDENTITY,
            array_column(
                self::IDENTITIES,
                'value',
            ),
        );

        return [
            ...array_map(
                static fn(string $word): AccessSubject => AccessSubject::identity(AccessSubjectKind::from($word)),
                $identities,
            ),
            ...array_map(
                AccessSubject::user(...),
                $values->all(self::USER),
            ),
            ...array_map(
                AccessSubject::userSubtree(...),
                $values->all(self::USER_SUBTREE),
            ),
            ...self::groupsOf($values),
            ...array_map(
                AccessSubject::node(...),
                $values->all(self::NODE),
            ),
        ];
    }

    /**
     * @return list<AccessSubject>
     *
     * @throws InvalidArgumentException
     */
    private static function groupsOf(SettingValues $values): array
    {
        $groups = $values->all(self::GROUP);
        $memberAttribute = $values->one(self::MEMBER_ATTRIBUTE);

        if ($memberAttribute === null) {
            return array_map(
                static fn(string $dn): AccessSubject => AccessSubject::group($dn),
                $groups,
            );
        }
        if ($groups === []) {
            throw new InvalidArgumentException(sprintf(
                'The attribute "%s" needs a group in "%s".',
                self::MEMBER_ATTRIBUTE,
                self::GROUP,
            ));
        }

        return array_map(
            static fn(string $dn): AccessSubject => AccessSubject::group(
                $dn,
                $memberAttribute,
            ),
            $groups,
        );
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

    /**
     * @throws InvalidArgumentException
     */
    private static function failMissing(string $attribute): never
    {
        throw new InvalidArgumentException(sprintf(
            'An access rule must hold the attribute "%s".',
            $attribute,
        ));
    }
}

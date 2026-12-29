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

namespace FreeDSx\Ldap\Server\Configuration\Directory\StoredRule;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubjectKind;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;

use function array_column;
use function array_map;
use function sprintf;

/**
 * Who a rule is for as the attributes of its entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RuleSubjectAttributes
{
    public const IDENTITY = 'freeDSxSubjectIdentity';

    public const USER = 'freeDSxSubjectUser';

    public const USER_SUBTREE = 'freeDSxSubjectUserSubtree';

    public const GROUP = 'freeDSxSubjectGroup';

    public const NODE = 'freeDSxSubjectNode';

    public const MEMBER_ATTRIBUTE = 'freeDSxSubjectMemberAttribute';

    public const ALL = [
        self::IDENTITY,
        self::USER,
        self::USER_SUBTREE,
        self::GROUP,
        self::NODE,
        self::MEMBER_ATTRIBUTE,
    ];

    public const DN_VALUED = [
        self::USER,
        self::USER_SUBTREE,
        self::GROUP,
    ];

    private const IDENTITIES = [
        RuleSubjectKind::Anyone,
        RuleSubjectKind::Anonymous,
        RuleSubjectKind::Authenticated,
        RuleSubjectKind::Self,
        RuleSubjectKind::Administrators,
        RuleSubjectKind::Replicas,
    ];

    /**
     * @param list<RuleSubject> $subjects
     *
     * @return array<string, list<string>>
     */
    public static function of(array $subjects): array
    {
        $attributes = [];

        foreach ($subjects as $subject) {
            $kind = $subject->getKind();
            $attribute = match ($kind) {
                RuleSubjectKind::User => self::USER,
                RuleSubjectKind::UserSubtree => self::USER_SUBTREE,
                RuleSubjectKind::Group => self::GROUP,
                RuleSubjectKind::Node => self::NODE,
                default => self::IDENTITY,
            };
            $attributes[$attribute][] = $attribute === self::IDENTITY
                ? $kind->value
                : $subject->getValue();

            if ($kind === RuleSubjectKind::Group) {
                $attributes[self::MEMBER_ATTRIBUTE] = [$subject->getMemberAttribute()];
            }
        }

        return $attributes;
    }

    /**
     * @return list<RuleSubject>
     *
     * @throws InvalidArgumentException when any is unknown or malformed
     */
    public static function read(SettingValues $values): array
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
                static fn(string $word): RuleSubject => RuleSubject::identity(RuleSubjectKind::from($word)),
                $identities,
            ),
            ...array_map(
                RuleSubject::user(...),
                $values->all(self::USER),
            ),
            ...array_map(
                RuleSubject::userSubtree(...),
                $values->all(self::USER_SUBTREE),
            ),
            ...self::groupsOf($values),
            ...array_map(
                RuleSubject::node(...),
                $values->all(self::NODE),
            ),
        ];
    }

    /**
     * @return list<RuleSubject>
     *
     * @throws InvalidArgumentException
     */
    private static function groupsOf(SettingValues $values): array
    {
        $groups = $values->all(self::GROUP);
        $memberAttribute = $values->one(self::MEMBER_ATTRIBUTE);

        if ($memberAttribute === null) {
            return array_map(
                static fn(string $dn): RuleSubject => RuleSubject::group($dn),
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
            static fn(string $dn): RuleSubject => RuleSubject::group(
                $dn,
                $memberAttribute,
            ),
            $groups,
        );
    }
}

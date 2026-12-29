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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubjects;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;

use function array_filter;
use function array_map;
use function array_values;
use function in_array;
use function sprintf;
use function str_starts_with;
use function strtolower;

/**
 * The attributes that the entry of every kind of rule holds.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RuleAttributes
{
    public const ORDER = 'freeDSxRuleOrder';

    // A later version's parts share the prefix.
    private const PART_PREFIX = 'freedsx';

    /**
     * @return array<string, list<string>> What identifies the rule, without who it is for.
     */
    public static function heading(
        string $objectClass,
        string $name,
        int $order,
        ?string $description,
    ): array {
        return [
            AttributeTypeOid::NAME_OBJECT_CLASS => [
                ObjectClassOid::NAME_TOP,
                ObjectClassOid::NAME_FREEDSX_SERVER_CONFIG,
                $objectClass,
            ],
            AttributeTypeOid::NAME_CN => [$name],
            AttributeTypeOid::NAME_DESCRIPTION => $description === null
                ? []
                : [$description],
            self::ORDER => [(string) $order],
        ];
    }

    /**
     * @param array<string, list<string>> $attributes
     * @param list<string> $dnValued Each that holds DNs beside those of who the rule is for.
     *
     * @return array<string, list<string>> The attributes that have a value, each without its duplicates.
     */
    public static function distinct(
        array $attributes,
        array $dnValued = [],
    ): array {
        $dnValued = [
            ...RuleSubjectAttributes::DN_VALUED,
            ...$dnValued,
        ];
        $distinct = [];

        foreach ($attributes as $attribute => $values) {
            $distinct[$attribute] = self::distinctValues(
                $values,
                areDNs: in_array(
                    $attribute,
                    $dnValued,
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
     * @param list<string> $parts The attributes only this kind of rule takes.
     *
     * @throws InvalidArgumentException when the entry is of another class or holds a part the rule does not take
     */
    public static function assertRule(
        Entry $entry,
        string $objectClass,
        array $parts,
    ): void {
        self::assertKnownParts(
            $entry,
            $parts,
        );
        $classes = $entry->get(AttributeTypeOid::NAME_OBJECT_CLASS);

        if ($classes?->has($objectClass, caseSensitive: false) !== true) {
            throw new InvalidArgumentException(sprintf(
                'The rule must be of the class "%s".',
                $objectClass,
            ));
        }
    }

    /**
     * @param list<RuleSubject> $subjects Their member attributes are checked beside the names.
     * @param list<string> $names
     *
     * @throws InvalidArgumentException when the schema does not define an attribute the rule names
     */
    public static function assertNamesDefined(
        Schema $schema,
        array $subjects,
        array $names = [],
    ): void {
        $names = [
            ...$names,
            ...RuleSubjects::memberAttributes($subjects),
        ];

        // A rule with a misspelled attribute would silently cover nothing.
        foreach ($names as $name) {
            if ($schema->getAttributeType($name) === null) {
                throw new InvalidArgumentException('The schema does not define an attribute the rule names.');
            }
        }
    }

    /**
     * @return non-negative-int
     *
     * @throws InvalidArgumentException when it is malformed or missing
     */
    public static function orderOf(SettingValues $values): int
    {
        return $values->nonNegativeInteger(self::ORDER) ?? self::failMissing(self::ORDER);
    }

    /**
     * @throws InvalidArgumentException
     */
    public static function failMissing(string $attribute): never
    {
        throw new InvalidArgumentException(sprintf(
            'The rule must hold the attribute "%s".',
            $attribute,
        ));
    }

    /**
     * @param list<string> $parts
     *
     * @throws InvalidArgumentException
     */
    private static function assertKnownParts(
        Entry $entry,
        array $parts,
    ): void {
        $known = array_map(
            strtolower(...),
            [
                self::ORDER,
                ...RuleSubjectAttributes::ALL,
                ...$parts,
            ],
        );

        foreach ($entry->getAttributes() as $attribute) {
            $name = strtolower($attribute->getName());

            if (!str_starts_with($name, self::PART_PREFIX)) {
                continue;
            }

            if ($attribute->hasOptions() || !in_array($name, $known, true)) {
                throw new InvalidArgumentException(sprintf(
                    'The rule cannot hold the attribute "%s".',
                    $attribute->getDescription(),
                ));
            }
        }
    }

    /**
     * @param list<string> $values
     *
     * @return list<string>
     */
    private static function distinctValues(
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
}

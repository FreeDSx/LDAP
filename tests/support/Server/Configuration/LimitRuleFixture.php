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

namespace Tests\Support\FreeDSx\Ldap\Server\Configuration;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\LimitRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;

use function array_filter;

/**
 * Builds search limit rule entries that return anyone at most three entries by default.
 */
final class LimitRuleFixture
{
    public const SIZE = 'freeDSxLimitSize';

    private function __construct() {}

    public static function dn(string $name): string
    {
        return "cn=$name," . ConfigDn::Limits->value;
    }

    /**
     * @param array<string, list<string>> $attributes Replaces the defaults. An empty list leaves one out.
     */
    public static function entry(
        string $name,
        array $attributes = [],
    ): Entry {
        return Entry::fromArray(
            self::dn($name),
            self::attributes(
                $name,
                $attributes,
            ),
        );
    }

    /**
     * @param array<string, list<string>> $attributes Replaces the defaults. An empty list leaves one out.
     *
     * @return array<string, list<string>>
     */
    public static function attributes(
        string $name,
        array $attributes = [],
    ): array {
        return array_filter(
            [
                'objectClass' => [LimitRuleEntry::OBJECT_CLASS],
                'cn' => [$name],
                RuleAttributes::ORDER => ['10'],
                RuleSubjectAttributes::IDENTITY => ['anyone'],
                self::SIZE => ['3'],
                ...$attributes,
            ],
            static fn(array $values): bool => $values !== [],
        );
    }
}

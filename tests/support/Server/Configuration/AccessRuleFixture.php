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
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;

use function array_filter;

/**
 * Builds access rule entries that cover anyone searching any entry by default.
 */
final class AccessRuleFixture
{
    private function __construct() {}

    public static function dn(string $name): string
    {
        return "cn=$name," . ConfigDn::Access->value;
    }

    /**
     * @param array<string, list<string>> $attributes Replaces the defaults. An empty list leaves one out.
     */
    public static function deny(
        string $name,
        array $attributes = [],
    ): Entry {
        return Entry::fromArray(
            self::dn($name),
            self::denyAttributes(
                $name,
                $attributes,
            ),
        );
    }

    /**
     * @param array<string, list<string>> $attributes Replaces the defaults. An empty list leaves one out.
     */
    public static function allow(
        string $name,
        array $attributes = [],
    ): Entry {
        return self::deny(
            $name,
            [
                AccessRuleEntry::EFFECT => ['allow'],
                ...$attributes,
            ],
        );
    }

    /**
     * @param array<string, list<string>> $attributes Replaces the defaults. An empty list leaves one out.
     *
     * @return array<string, list<string>>
     */
    public static function denyAttributes(
        string $name,
        array $attributes = [],
    ): array {
        return array_filter(
            [
                'objectClass' => [AccessRuleEntry::OBJECT_CLASS],
                'cn' => [$name],
                RuleAttributes::ORDER => ['10'],
                AccessRuleEntry::EFFECT => ['deny'],
                AccessRuleEntry::RIGHT => ['search'],
                RuleSubjectAttributes::IDENTITY => ['anyone'],
                AccessRuleEntry::EVERY_ENTRY => ['TRUE'],
                ...$attributes,
            ],
            static fn(array $values): bool => $values !== [],
        );
    }
}

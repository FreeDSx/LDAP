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

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\EntryName;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\CheckedSchemaSet;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaAssembly;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSet;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSetChecks;

use function array_values;

/**
 * Builds schema sets from the descriptions of their definitions, and what checks and combines them.
 */
final class SchemaSetFixture
{
    public const COLOR = "( 1.3.6.1.4.1.99999.20.1 NAME 'acmeColor' EQUALITY 2.5.13.2 SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )";

    public const BADGE = "( 1.3.6.1.4.1.99999.20.2 NAME 'acmeBadge' EQUALITY 2.5.13.2 SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )";

    private function __construct() {}

    public static function dn(string $name): string
    {
        return EntryName::toDn(
            $name,
            ConfigDn::Schemas,
        )->toString();
    }

    /**
     * @param list<string> $attributeTypes
     * @param list<string> $objectClasses
     */
    public static function entry(
        string $name,
        array $attributeTypes = [self::COLOR],
        array $objectClasses = [],
    ): Entry {
        return Entry::fromArray(
            self::dn($name),
            [
                'objectClass' => [SchemaEntry::OBJECT_CLASS],
                'cn' => [$name],
                'attributeTypes' => $attributeTypes,
                'objectClasses' => $objectClasses,
            ],
        );
    }

    /**
     * @param list<string> $attributeTypes
     * @param list<string> $objectClasses
     */
    public static function set(
        string $name,
        array $attributeTypes = [self::COLOR],
        array $objectClasses = [],
    ): SchemaSet {
        return SchemaEntry::read(self::entry(
            $name,
            $attributeTypes,
            $objectClasses,
        ));
    }

    /**
     * A set held against the shipped schema, and against what the server would serve with it.
     */
    public static function checked(
        SchemaSet $set,
        SchemaSet ...$earlier,
    ): CheckedSchemaSet {
        $shipped = TestServerOptions::defaults()->getSchema();

        return new CheckedSchemaSet(
            $set,
            $shipped,
            $shipped->merge($set->definitions),
            array_values($earlier),
        );
    }

    /**
     * The checks a server runs.
     */
    public static function checks(): SchemaSetChecks
    {
        return Container::forServer(TestServerOptions::defaults())->get(SchemaSetChecks::class);
    }

    public static function assembly(?Schema $shipped = null): SchemaAssembly
    {
        return new SchemaAssembly(
            $shipped ?? TestServerOptions::defaults()->getSchema(),
            self::checks(),
        );
    }
}

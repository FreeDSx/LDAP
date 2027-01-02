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
use FreeDSx\Ldap\Schema\SchemaSourceInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\EntryName;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\CheckedSchemaSet;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\InitialSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaAssembly;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSet;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSetChecks;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\ServedSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemas;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;

use function array_filter;
use function array_values;

/**
 * Builds schema sets from the descriptions of their definitions, and what serves them from storage.
 */
final class SchemaSetFixture
{
    public const COLOR = "( 1.3.6.1.4.1.99999.20.1 NAME 'acmeColor' EQUALITY 2.5.13.2 SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )";

    public const BADGE = "( 1.3.6.1.4.1.99999.20.2 NAME 'acmeBadge' EQUALITY 2.5.13.2 SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )";

    public const LINKED = "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeOwner' EQUALITY 2.5.13.1 SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 X-LINKED 'TRUE' )";

    public const PHONE = "( 1.3.6.1.4.1.99999.20.4 NAME 'acmePhone' EQUALITY 2.5.13.20 SYNTAX 1.3.6.1.4.1.1466.115.121.1.50 )";

    public const SECRET = "( 1.3.6.1.4.1.99999.20.5 NAME 'acmeSecret' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-CONFIDENTIAL 'TRUE' )";

    public const PIN = "( 1.3.6.1.4.1.99999.20.6 NAME 'acmePin' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-SECRET 'TRUE' )";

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
            self::attributes(
                $name,
                $attributeTypes,
                $objectClasses,
            ),
        );
    }

    /**
     * @param list<string> $attributeTypes
     * @param list<string> $objectClasses
     *
     * @return array<string, list<string>>
     */
    public static function attributes(
        string $name,
        array $attributeTypes,
        array $objectClasses = [],
    ): array {
        return array_filter([
            'objectClass' => [SchemaEntry::OBJECT_CLASS],
            'cn' => [$name],
            'attributeTypes' => $attributeTypes,
            'objectClasses' => $objectClasses,
        ]);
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

    /**
     * @param array<string, SchemaSourceInterface> $sources
     */
    public static function servedFrom(
        InMemoryStorage $storage,
        array $sources = [],
        ClockInterface $clock = new SystemClock(),
        ?ReadEntryInterface $reads = null,
    ): ServedSchemas {
        $assembly = self::assembly();

        return new ServedSchemas(
            new StoredSchemas(
                $reads ?? $storage,
                $storage,
            ),
            new InitialSchemas(
                $sources,
                $assembly,
                $clock,
            ),
            $assembly,
            $clock,
        );
    }
}

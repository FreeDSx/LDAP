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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\SchemaParseException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Schema\Parser\SubschemaEntryParser;
use FreeDSx\Ldap\Schema\SchemaLoadMode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\EntryName;

use function array_filter;
use function array_search;
use function array_values;
use function sprintf;
use function strcasecmp;

/**
 * A schema set as the entry the directory stores it in.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemaEntry
{
    public const OBJECT_CLASS = 'freeDSxSchema';

    private const DEFINITIONS = [
        AttributeTypeOid::NAME_ATTRIBUTE_TYPES,
        AttributeTypeOid::NAME_OBJECT_CLASSES,
        AttributeTypeOid::NAME_LDAP_SYNTAXES,
    ];

    /**
     * Whether an entry at the DN is a schema set.
     */
    public static function isSchema(Dn $dn): bool
    {
        return $dn->isChildOf(ConfigDn::Schemas->dn());
    }

    /**
     * Whether the attribute holds the definitions of a schema set.
     */
    public static function holdsDefinitions(Attribute $attribute): bool
    {
        foreach (self::DEFINITIONS as $name) {
            if (strcasecmp($attribute->getName(), $name) === 0) {
                return true;
            }
        }

        return false;
    }

    public static function build(SchemaSet $set): Entry
    {
        return Entry::fromArray(
            EntryName::toDn(
                $set->name,
                ConfigDn::Schemas,
            )->toString(),
            [
                AttributeTypeOid::NAME_OBJECT_CLASS => [
                    ObjectClassOid::NAME_TOP,
                    ObjectClassOid::NAME_FREEDSX_SERVER_CONFIG,
                    self::OBJECT_CLASS,
                ],
                AttributeTypeOid::NAME_CN => [$set->name],
                ...array_filter($set->descriptions()),
            ],
        );
    }

    /**
     * @throws InvalidArgumentException when the entry is not a schema or holds a definition that does not parse
     */
    public static function read(Entry $entry): SchemaSet
    {
        $classes = $entry->get(AttributeTypeOid::NAME_OBJECT_CLASS);

        if ($classes?->has(self::OBJECT_CLASS, caseSensitive: false) !== true) {
            throw new InvalidArgumentException(sprintf(
                'The schema must be of the class "%s".',
                self::OBJECT_CLASS,
            ));
        }
        self::assertUntagged($entry);

        try {
            return new SchemaSet(
                EntryName::of($entry),
                (new SubschemaEntryParser())->parse(
                    $entry,
                    SchemaLoadMode::Strict,
                ),
            );
        } catch (SchemaParseException $e) {
            // The parse failure is not chained because a log would print the definition it repeats.
            throw new InvalidArgumentException(self::describe(
                $e,
                $entry,
            ));
        }
    }

    private static function describe(
        SchemaParseException $failure,
        Entry $entry,
    ): string {
        if ($failure->getOffset() < 0) {
            return $failure->getReason();
        }

        return sprintf(
            '%s does not parse at offset %d: %s.',
            self::locate(
                $failure->getDefinition(),
                $entry,
            ),
            $failure->getOffset(),
            $failure->getReason(),
        );
    }

    /**
     * Names a definition by its place in the entry.
     */
    private static function locate(
        string $definition,
        Entry $entry,
    ): string {
        foreach (self::DEFINITIONS as $name) {
            $position = array_search(
                $definition,
                array_values($entry->get($name)?->getValues() ?? []),
                true,
            );

            if ($position !== false) {
                return sprintf(
                    'Value %d of "%s"',
                    $position + 1,
                    $name,
                );
            }
        }

        return 'A definition';
    }

    /**
     * A definition under an option would be stored without ever being used.
     *
     * @throws InvalidArgumentException
     */
    private static function assertUntagged(Entry $entry): void
    {
        foreach ($entry->getAttributes() as $attribute) {
            if (!$attribute->hasOptions() || !self::holdsDefinitions($attribute)) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The attribute "%s" of a schema cannot carry options.',
                $attribute->getName(),
            ));
        }
    }
}

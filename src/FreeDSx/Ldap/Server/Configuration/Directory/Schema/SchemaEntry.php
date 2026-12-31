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
use function sprintf;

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

        try {
            return new SchemaSet(
                EntryName::of($entry),
                (new SubschemaEntryParser())->parse(
                    $entry,
                    SchemaLoadMode::Strict,
                ),
            );
        } catch (SchemaParseException $e) {
            throw new InvalidArgumentException(
                $e->getMessage(),
                previous: $e,
            );
        }
    }
}

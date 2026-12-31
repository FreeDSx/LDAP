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

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\DefinitionIdentifiers;
use FreeDSx\Ldap\Schema\Definition\LdapSyntax;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Schema;

use function array_map;
use function array_merge;

/**
 * Schema definitions kept together under one name.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemaSet
{
    public function __construct(
        public string $name,
        public Schema $definitions,
    ) {}

    /**
     * @return list<AttributeType|ObjectClass|LdapSyntax>
     */
    public function all(): array
    {
        return [
            ...$this->definitions->getLdapSyntaxes(),
            ...$this->definitions->getAttributeTypes(),
            ...$this->definitions->getObjectClasses(),
        ];
    }

    /**
     * @return list<string> The OID and the lowercased names of every definition.
     */
    public function identifiers(): array
    {
        return array_merge(...array_map(
            DefinitionIdentifiers::of(...),
            $this->all(),
        ));
    }

    /**
     * The description of each definition, by the attribute that publishes its kind.
     *
     * @return array<string, list<string>>
     */
    public function descriptions(): array
    {
        return [
            AttributeTypeOid::NAME_LDAP_SYNTAXES => array_map(
                static fn(LdapSyntax $syntax): string => $syntax->toDescriptionString(),
                $this->definitions->getLdapSyntaxes(),
            ),
            AttributeTypeOid::NAME_ATTRIBUTE_TYPES => array_map(
                static fn(AttributeType $type): string => $type->toDescriptionString(),
                $this->definitions->getAttributeTypes(),
            ),
            AttributeTypeOid::NAME_OBJECT_CLASSES => array_map(
                static fn(ObjectClass $class): string => $class->toDescriptionString(),
                $this->definitions->getObjectClasses(),
            ),
        ];
    }
}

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

use Closure;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Exception\SchemaParseException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\DefinitionIdentifiers;
use FreeDSx\Ldap\Schema\Definition\LdapSyntax;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaLoadMode;
use FreeDSx\Ldap\Schema\Validation\SchemaReferenceValidator;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\EntryName;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\CheckedSchemaSet;

use function array_slice;

/**
 * Combines the schemas the server ships with the sets given to it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemaAssembly
{
    public function __construct(
        public Schema $shipped,
        private SchemaSetChecks $checks,
    ) {}

    /**
     * The schema with sets that were never stored, refusing one that redefines what the server ships.
     *
     * @param list<SchemaSet> $sets
     *
     * @throws UnreadableEntryException when a set cannot be used
     */
    public function withNew(array $sets): Schema
    {
        $this->checkEach(
            $sets,
            $this->complete($sets),
            $this->checks->assertNew(...),
        );

        return $this->withStored($sets);
    }

    /**
     * The schema with a new set beside the stored ones.
     *
     * @param list<SchemaSet> $stored
     *
     * @throws UnreadableEntryException when a set cannot be used
     */
    public function withAdded(
        SchemaSet $added,
        array $stored,
    ): Schema {
        $sets = [
            ...$stored,
            $added,
        ];
        $this->check(
            $added,
            $stored,
            $this->complete($sets),
            $this->checks->assertNew(...),
        );

        return $this->withStored($sets);
    }

    /**
     * The schema with stored sets in place of any definitions a later release came to ship.
     *
     * @param list<SchemaSet> $sets
     *
     * @throws UnreadableEntryException when a set cannot be used
     */
    public function withStored(array $sets): Schema
    {
        if ($sets === []) {
            return $this->shipped;
        }
        $complete = $this->complete($sets);

        $this->checkEach(
            $sets,
            $complete,
            $this->checks->assertUsable(...),
        );
        $linked = new LinkedAttributes($complete);
        $this->checkEach(
            $sets,
            $complete,
            static fn(CheckedSchemaSet $checked) => self::assertLinksUsable(
                $checked->set,
                $linked,
            ),
        );

        return $complete;
    }

    /**
     * @param list<SchemaSet> $sets
     *
     * @return list<string> The names of the shipped definitions that a set replaces with a different one.
     */
    public function replacedBy(array $sets): array
    {
        $added = self::add(
            new Schema(),
            $sets,
        );
        $replaced = [];

        foreach ($this->shippedDefinitions() as $shipped) {
            $stored = self::sameIn(
                $added,
                $shipped,
            );

            if ($stored === null || $stored->toDescriptionString() === $shipped->toDescriptionString()) {
                continue;
            }
            $replaced[] = self::nameOf($shipped);
        }

        return $replaced;
    }

    /**
     * @param list<SchemaSet> $sets
     *
     * @return list<string> The names of the shipped definitions still used that refer to one no longer there.
     */
    public function brokenBy(array $sets): array
    {
        $complete = $this->complete($sets);
        $broken = [];

        foreach ($this->shippedDefinitions() as $shipped) {
            if (self::sameIn($complete, $shipped) !== $shipped || self::isResolvable($shipped, $complete)) {
                continue;
            }
            $broken[] = self::nameOf($shipped);
        }

        return $broken;
    }

    private static function isResolvable(
        AttributeType|ObjectClass|LdapSyntax $definition,
        Schema $complete,
    ): bool {
        $alone = new Schema();
        self::addDefinition(
            $alone,
            $definition,
        );

        try {
            (new SchemaReferenceValidator($complete))->validate(
                $alone,
                SchemaLoadMode::Strict,
            );
        } catch (SchemaParseException) {
            return false;
        }

        return true;
    }

    private static function nameOf(AttributeType|ObjectClass|LdapSyntax $definition): string
    {
        return $definition instanceof LdapSyntax
            ? $definition->oid
            : $definition->primaryName();
    }

    /**
     * @param list<SchemaSet> $sets
     */
    private function complete(array $sets): Schema
    {
        $added = self::add(
            new Schema(),
            $sets,
        );
        $complete = new Schema();

        foreach ($this->shipped->getMatchingRules() as $rule) {
            $complete->addMatchingRule($rule);
        }

        // Left out whole because a merge would keep the shipped one under any name the stored one lacks.
        foreach ($this->shippedDefinitions() as $shipped) {
            if (self::sameIn($added, $shipped) === null) {
                self::addDefinition(
                    $complete,
                    $shipped,
                );
            }
        }

        return self::add(
            $complete,
            $sets,
        );
    }

    /**
     * @return list<AttributeType|ObjectClass|LdapSyntax>
     */
    private function shippedDefinitions(): array
    {
        $shipped = new SchemaSet(
            'shipped',
            $this->shipped,
        );

        return $shipped->all();
    }

    /**
     * @param list<SchemaSet> $sets
     */
    private static function add(
        Schema $schema,
        array $sets,
    ): Schema {
        foreach ($sets as $set) {
            foreach ($set->all() as $definition) {
                self::addDefinition(
                    $schema,
                    $definition,
                );
            }
        }

        return $schema;
    }

    private static function addDefinition(
        Schema $schema,
        AttributeType|ObjectClass|LdapSyntax $definition,
    ): void {
        match (true) {
            $definition instanceof AttributeType => $schema->addAttributeType($definition),
            $definition instanceof ObjectClass => $schema->addObjectClass($definition),
            $definition instanceof LdapSyntax => $schema->addSyntax($definition),
        };
    }

    /**
     * The definition of the same kind that shares a name or OID with the one given.
     */
    private static function sameIn(
        Schema $schema,
        AttributeType|ObjectClass|LdapSyntax $definition,
    ): AttributeType|ObjectClass|LdapSyntax|null {
        foreach (DefinitionIdentifiers::of($definition) as $identifier) {
            $found = match (true) {
                $definition instanceof AttributeType => $schema->getAttributeType($identifier),
                $definition instanceof ObjectClass => $schema->getObjectClass($identifier),
                $definition instanceof LdapSyntax => $schema->getSyntax($identifier),
            };

            if ($found !== null) {
                return $found;
            }
        }

        return null;
    }

    /**
     * @param list<SchemaSet> $sets
     * @param Closure(CheckedSchemaSet): void $check
     *
     * @throws UnreadableEntryException naming the set that cannot be used
     */
    private function checkEach(
        array $sets,
        Schema $complete,
        Closure $check,
    ): void {
        foreach ($sets as $position => $set) {
            $this->check(
                $set,
                array_slice(
                    $sets,
                    0,
                    $position,
                ),
                $complete,
                $check,
            );
        }
    }

    /**
     * @param list<SchemaSet> $earlier
     * @param Closure(CheckedSchemaSet): void $check
     *
     * @throws UnreadableEntryException naming the set when it cannot be used
     */
    private function check(
        SchemaSet $set,
        array $earlier,
        Schema $complete,
        Closure $check,
    ): void {
        try {
            $check(new CheckedSchemaSet(
                $set,
                $this->shipped,
                $complete,
                $earlier,
            ));
        } catch (InvalidArgumentException $e) {
            throw new UnreadableEntryException(
                EntryName::toDn(
                    $set->name,
                    ConfigDn::Schemas,
                ),
                $e,
            );
        }
    }

    /**
     * @throws InvalidArgumentException when no storage could keep the links the set declares
     */
    private static function assertLinksUsable(
        SchemaSet $set,
        LinkedAttributes $linked,
    ): void {
        try {
            foreach ($set->definitions->getObjectClasses() as $class) {
                $linked->assertNoneRequiredBy($class);
            }

            foreach ($set->definitions->getAttributeTypes() as $type) {
                $linked->assertBacklinkIsDerivable($type);
            }
        } catch (RuntimeException $e) {
            throw new InvalidArgumentException(
                $e->getMessage(),
                previous: $e,
            );
        }
    }
}

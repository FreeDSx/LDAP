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

namespace Tests\Support\FreeDSx\Ldap\Schema;

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRule;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaSourceInterface;

/**
 * Supplies definitions a test builds itself, for what no shipped resource declares.
 */
final class FixedSchemaSource implements SchemaSourceInterface
{
    private function __construct(private readonly Schema $schema) {}

    /**
     * References are resolved once the sources are merged, so these may build on a resource merged alongside them.
     */
    public static function withAttributeTypes(AttributeType ...$types): self
    {
        $schema = new Schema();

        foreach ($types as $type) {
            $schema->addAttributeType($type);
        }

        return new self($schema);
    }

    /**
     * Object classes a test defines, with the types they name.
     *
     * @param list<ObjectClass> $classes
     */
    public static function withObjectClasses(
        array $classes,
        AttributeType ...$types,
    ): self {
        $source = self::withAttributeTypes(...$types);

        foreach ($classes as $class) {
            $source->schema->addObjectClass($class);
        }

        return $source;
    }

    /**
     * Matching rules carrying the comparators a test supplies, with the types that apply them.
     *
     * @param list<MatchingRule> $rules
     */
    public static function withMatchingRules(
        array $rules,
        AttributeType ...$types,
    ): self {
        $source = self::withAttributeTypes(...$types);

        foreach ($rules as $rule) {
            $source->schema->addMatchingRule($rule);
        }

        return $source;
    }

    public function load(): Schema
    {
        return $this->schema;
    }
}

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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryIndexShape;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class MemoryIndexShapeTest extends TestCase
{
    public function test_configurations_with_the_same_schema_share_a_shape(): void
    {
        self::assertTrue(self::shapeOf(TestServerOptions::unvalidatedCore())->equals(
            self::shapeOf(TestServerOptions::unvalidatedCore()),
        ));
    }

    public function test_an_unrelated_attribute_type_leaves_the_shape_unchanged(): void
    {
        $added = TestServerOptions::unvalidated(
            SchemaResource::Core,
            FixedSchemaSource::withAttributeTypes(self::badgeId(MatchingRuleOid::OID_CASE_IGNORE_MATCH)),
        );

        self::assertTrue(self::shapeOf(TestServerOptions::unvalidatedCore())->equals(self::shapeOf($added)));
    }

    public function test_a_new_subtype_of_the_bind_name_attribute_leaves_the_shape_unchanged(): void
    {
        $added = TestServerOptions::unvalidated(
            SchemaResource::Core,
            FixedSchemaSource::withAttributeTypes(new AttributeType(
                '1.3.6.1.4.1.99999.13.3',
                ['employeeLogin'],
                superTypeOid: '0.9.2342.19200300.100.1.1',
            )),
        );

        self::assertTrue(self::shapeOf(TestServerOptions::unvalidatedCore())->equals(self::shapeOf($added)));
    }

    public function test_a_different_bind_name_attribute_changes_the_shape(): void
    {
        $byMail = TestServerOptions::unvalidatedCore()->setIdentityResolver(new AttributeSearchBindNameResolver(
            '',
            'mail',
        ));

        self::assertFalse(self::shapeOf(TestServerOptions::unvalidatedCore())->equals(self::shapeOf($byMail)));
    }

    public function test_a_different_equality_rule_for_the_bind_name_attribute_changes_the_shape(): void
    {
        self::assertFalse(self::shapeOf(self::boundByBadge(MatchingRuleOid::OID_CASE_IGNORE_MATCH))->equals(
            self::shapeOf(self::boundByBadge(MatchingRuleOid::OID_CASE_EXACT_MATCH)),
        ));
    }

    public function test_a_new_linked_attribute_changes_the_shape(): void
    {
        $added = TestServerOptions::unvalidated(
            SchemaResource::Core,
            FixedSchemaSource::withAttributeTypes(self::teamMember()),
        );

        self::assertFalse(self::shapeOf(TestServerOptions::unvalidatedCore())->equals(self::shapeOf($added)));
    }

    public function test_a_back_link_reversing_a_linked_attribute_no_other_reverses_changes_the_shape(): void
    {
        $linked = TestServerOptions::unvalidated(
            SchemaResource::Core,
            FixedSchemaSource::withAttributeTypes(self::teamMember()),
        );
        $reversed = self::withTeams(
            self::teamMember(),
            self::teamOf('teamMember'),
        );

        self::assertFalse(self::shapeOf($linked)->equals(self::shapeOf($reversed)));
    }

    public function test_reordering_a_linked_attributes_names_changes_the_shape(): void
    {
        self::assertFalse(self::shapeOf(self::withTeams(self::teamMember(['teamMember', 'groupTeam'])))->equals(
            self::shapeOf(self::withTeams(self::teamMember(['groupTeam', 'teamMember']))),
        ));
    }

    public function test_a_back_link_naming_its_linked_attribute_by_an_alias_leaves_the_shape_unchanged(): void
    {
        self::assertTrue(self::shapeOf(self::withTeams(
            self::teamMember(['teamMember', 'groupTeam']),
            self::teamOf('teamMember'),
        ))->equals(self::shapeOf(self::withTeams(
            self::teamMember(['teamMember', 'groupTeam']),
            self::teamOf('groupTeam'),
        ))));
    }

    private static function shapeOf(ServerOptions $options): MemoryIndexShape
    {
        $container = Container::forServer($options);

        return MemoryIndexShape::of(
            $container->get(LinkedAttributes::class),
            $container->get(MemoryEqualityKeys::class),
        );
    }

    private static function boundByBadge(string $equalityOid): ServerOptions
    {
        return TestServerOptions::unvalidated(
            SchemaResource::Core,
            FixedSchemaSource::withAttributeTypes(self::badgeId($equalityOid)),
        )->setIdentityResolver(new AttributeSearchBindNameResolver(
            '',
            'badgeId',
        ));
    }

    private static function badgeId(string $equalityOid): AttributeType
    {
        return new AttributeType(
            '1.3.6.1.4.1.99999.13.4',
            ['badgeId'],
            equalityOid: $equalityOid,
            syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
        );
    }

    private static function withTeams(AttributeType ...$types): ServerOptions
    {
        return TestServerOptions::unvalidated(
            SchemaResource::Core,
            FixedSchemaSource::withAttributeTypes(...$types),
        );
    }

    /**
     * @param list<string> $names
     */
    private static function teamMember(array $names = ['teamMember']): AttributeType
    {
        return new AttributeType(
            '1.3.6.1.4.1.99999.13.6',
            $names,
            equalityOid: MatchingRuleOid::OID_DISTINGUISHED_NAME_MATCH,
            syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
            extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
        );
    }

    private static function teamOf(string $linkedBy): AttributeType
    {
        return new AttributeType(
            '1.3.6.1.4.1.99999.13.5',
            ['teamOf'],
            equalityOid: MatchingRuleOid::OID_DISTINGUISHED_NAME_MATCH,
            noUserModification: true,
            extensions: [AttributeType::EXTENSION_LINKED_BY => [$linkedBy]],
        );
    }
}

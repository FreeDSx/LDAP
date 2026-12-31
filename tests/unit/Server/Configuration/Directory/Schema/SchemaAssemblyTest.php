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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaAssembly;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SchemaAssemblyTest extends TestCase
{
    private const LATER_COLOR = "( 1.3.6.1.4.1.99999.20.1 NAME ( 'acmeColor' 'acmeColour' ) EQUALITY 2.5.13.5 SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )";

    private SchemaAssembly $subject;

    protected function setUp(): void
    {
        $this->subject = SchemaSetFixture::assembly(
            TestServerOptions::defaults()
                ->getSchema()
                ->merge(SchemaSetFixture::set(
                    'shipped later',
                    [
                        self::LATER_COLOR,
                        SchemaSetFixture::BADGE,
                    ],
                )->definitions),
        );
    }

    public function test_a_stored_definition_replaces_the_shipped_one_whole(): void
    {
        $schema = $this->subject->withStored([SchemaSetFixture::set('acme')]);

        self::assertSame(
            [
                '2.5.13.2',
                null,
            ],
            [
                $schema->getAttributeType('acmeColor')?->equalityOid,
                $schema->getAttributeType('acmeColour'),
            ],
        );
    }

    public function test_only_shipped_definitions_that_differ_are_reported_as_replaced(): void
    {
        self::assertSame(
            ['acmeColor'],
            $this->subject->replacedBy([SchemaSetFixture::set(
                'acme',
                [
                    SchemaSetFixture::COLOR,
                    SchemaSetFixture::BADGE,
                ],
            )]),
        );
    }

    public function test_shipped_definitions_that_refer_to_a_missing_name_are_reported_as_broken(): void
    {
        $subject = SchemaSetFixture::assembly(
            TestServerOptions::defaults()
                ->getSchema()
                ->merge(SchemaSetFixture::set(
                    'shipped later',
                    [
                        self::LATER_COLOR,
                        "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeShade' SUP acmeColour )",
                    ],
                    [
                        "( 1.3.6.1.4.1.99999.20.8 NAME 'acmePaint' SUP top STRUCTURAL MUST acmeColour )",
                        "( 1.3.6.1.4.1.99999.20.9 NAME 'acmeWidget' SUP top STRUCTURAL MUST acmeColor )",
                    ],
                )->definitions),
        );

        self::assertSame(
            [
                'acmeShade',
                'acmePaint',
            ],
            $subject->brokenBy([SchemaSetFixture::set('acme')]),
        );
    }

    public function test_a_new_set_may_not_replace_a_shipped_definition_and_is_refused_by_its_dn(): void
    {
        $this->expectException(UnreadableEntryException::class);
        $this->expectExceptionMessage(SchemaSetFixture::dn('acme'));

        $this->subject->withNew([SchemaSetFixture::set('acme')]);
    }

    public function test_a_set_may_be_added_beside_a_stored_one_that_replaces_a_shipped_definition(): void
    {
        $schema = $this->subject->withAdded(
            SchemaSetFixture::set(
                'shades',
                ["( 1.3.6.1.4.1.99999.20.3 NAME 'acmeShade' SUP acmeColor )"],
            ),
            [SchemaSetFixture::set('acme')],
        );

        self::assertSame(
            '2.5.13.2',
            $schema->getAttributeType('acmeColor')?->equalityOid,
        );
        self::assertNotNull($schema->getAttributeType('acmeShade'));
    }

    public function test_an_added_set_may_not_replace_a_shipped_definition(): void
    {
        $this->expectException(UnreadableEntryException::class);
        $this->expectExceptionMessage(SchemaSetFixture::dn('acme'));

        $this->subject->withAdded(
            SchemaSetFixture::set('acme'),
            [],
        );
    }

    public function test_a_set_may_name_the_definitions_of_another(): void
    {
        $schema = $this->subject->withNew([
            SchemaSetFixture::set(
                'classes',
                [],
                ["( 1.3.6.1.4.1.99999.20.9 NAME 'acmeWidget' SUP top STRUCTURAL MUST acmeSize )"],
            ),
            SchemaSetFixture::set(
                'types',
                ["( 1.3.6.1.4.1.99999.20.3 NAME 'acmeSize' SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 )"],
            ),
        ]);

        self::assertNotNull($schema->getObjectClass('acmeWidget'));
        self::assertNotNull($schema->getAttributeType('acmeSize'));
    }

    public function test_a_back_link_that_reverses_no_linked_attribute_is_refused(): void
    {
        $this->expectException(UnreadableEntryException::class);
        $this->expectExceptionMessage(SchemaSetFixture::dn('links'));

        $this->subject->withNew([SchemaSetFixture::set(
            'links',
            ["( 1.3.6.1.4.1.99999.20.3 NAME 'acmeTeamOf' EQUALITY 2.5.13.1 SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 NO-USER-MODIFICATION USAGE dSAOperation X-LINKED-BY 'cn' )"],
        )]);
    }

    public function test_an_object_class_requiring_a_linked_attribute_by_its_oid_is_refused(): void
    {
        $this->expectException(UnreadableEntryException::class);
        $this->expectExceptionMessage('The object class "acmeTeam" requires "member"');

        $this->subject->withNew([SchemaSetFixture::set(
            'teams',
            [],
            ["( 1.3.6.1.4.1.99999.20.9 NAME 'acmeTeam' SUP top STRUCTURAL MUST 2.5.4.31 )"],
        )]);
    }
}

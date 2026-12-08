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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Schema;

use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Search\Filter\FilterAttributeInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class UndefinedAttributeTypesTest extends TestCase
{
    #[DataProvider('modeProvider')]
    public function test_only_a_mode_that_stores_undefined_types_matches_them_by_octets(
        SchemaValidationMode $mode,
        bool $expected,
    ): void {
        $subject = new UndefinedAttributeTypes(
            SchemaResource::Core->load(),
            $mode,
        );

        self::assertSame(
            $expected,
            $subject->matchesByOctets(Filters::equal(
                'shoeSize',
                '9',
            )),
        );
    }

    public static function modeProvider(): Generator
    {
        yield 'strict' => [
            SchemaValidationMode::Strict,
            false,
        ];
        yield 'lenient' => [
            SchemaValidationMode::Lenient,
            true,
        ];
        yield 'off' => [
            SchemaValidationMode::Off,
            true,
        ];
    }

    public function test_a_derived_type_is_never_matched_by_octets_even_when_the_schema_omits_it(): void
    {
        $subject = new UndefinedAttributeTypes(
            new Schema(),
            SchemaValidationMode::Off,
        );

        self::assertFalse($subject->matchesByOctets(Filters::equal(
            'entryDN',
            'cn=alice,dc=example,dc=com',
        )));
    }

    #[DataProvider('descriptionProvider')]
    public function test_only_a_well_formed_description_of_a_type_outside_the_schema_matches_by_octets(
        FilterAttributeInterface $filter,
        bool $expected,
    ): void {
        $subject = new UndefinedAttributeTypes(
            SchemaResource::Core->load(),
            SchemaValidationMode::Off,
        );

        self::assertSame(
            $expected,
            $subject->matchesByOctets($filter),
        );
    }

    public static function descriptionProvider(): Generator
    {
        yield 'an undefined type with options' => [
            Filters::present('shoeSize;x-tag'),
            true,
        ];
        yield 'a defined type' => [
            Filters::present('cn'),
            false,
        ];
        yield 'a malformed description' => [
            Filters::present('shoe_size'),
            false,
        ];
        yield 'an extensible match naming no type' => [
            Filters::extensible(
                null,
                '9',
                null,
            ),
            false,
        ];
    }
}

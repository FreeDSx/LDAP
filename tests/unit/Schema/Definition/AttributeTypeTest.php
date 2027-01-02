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

namespace Tests\Unit\FreeDSx\Ldap\Schema\Definition;

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeUsage;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AttributeTypeTest extends TestCase
{
    public function test_description_string_minimal(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
        );

        self::assertSame(
            "( 2.5.4.3 NAME 'cn' )",
            $attr->toDescriptionString(),
        );
    }

    public function test_description_string_with_alias(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn', 'commonName'],
        );

        self::assertSame(
            "( 2.5.4.3 NAME ( 'cn' 'commonName' ) )",
            $attr->toDescriptionString(),
        );
    }

    public function test_description_string_with_all_string_fields(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
            equalityOid: '2.5.13.2',
            orderingOid: '2.5.13.3',
            substringOid: '2.5.13.4',
            syntaxOid: '1.3.6.1.4.1.1466.115.121.1.15',
            superTypeOid: '2.5.4.41',
            desc: 'common name',
        );

        self::assertSame(
            "( 2.5.4.3 NAME 'cn' DESC 'common name' SUP 2.5.4.41 EQUALITY 2.5.13.2 ORDERING 2.5.13.3 SUBSTR 2.5.13.4 SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
            $attr->toDescriptionString(),
        );
    }

    public function test_description_string_with_boolean_flags(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
            singleValue: true,
            collective: true,
        );

        self::assertSame(
            "( 2.5.4.3 NAME 'cn' SINGLE-VALUE COLLECTIVE )",
            $attr->toDescriptionString(),
        );
    }

    public function test_description_string_no_user_modification(): void
    {
        $attr = new AttributeType(
            oid: '2.5.18.1',
            names: ['createTimestamp'],
            noUserModification: true,
            usage: AttributeUsage::DirectoryOperation,
        );

        self::assertSame(
            "( 2.5.18.1 NAME 'createTimestamp' NO-USER-MODIFICATION USAGE directoryOperation )",
            $attr->toDescriptionString(),
        );
    }

    public function test_description_string_usage_user_applications_is_omitted(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
            usage: AttributeUsage::UserApplications,
        );

        self::assertStringNotContainsString(
            'USAGE',
            $attr->toDescriptionString(),
        );
    }

    public function test_description_string_with_obsolete(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
            obsolete: true,
        );

        self::assertSame(
            "( 2.5.4.3 NAME 'cn' OBSOLETE )",
            $attr->toDescriptionString(),
        );
    }

    public function test_an_attribute_is_not_confidential_by_default(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
        );

        self::assertFalse($attr->isConfidential());
    }

    public function test_an_attribute_is_confidential_when_the_extension_is_set(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [
                AttributeType::EXTENSION_CONFIDENTIAL => [AttributeType::EXTENSION_ENABLED_VALUE],
            ],
        );

        self::assertSame(
            [true, false],
            [$attr->isConfidential(), $attr->isSecret()],
        );
    }

    public function test_a_secret_attribute_is_confidential_too(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [
                AttributeType::EXTENSION_SECRET => [AttributeType::EXTENSION_ENABLED_VALUE],
            ],
        );

        self::assertSame(
            [true, true],
            [$attr->isConfidential(), $attr->isSecret()],
        );
    }

    public function test_an_extension_is_set_in_any_case(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [
                AttributeType::EXTENSION_SECRET => ['true'],
            ],
        );

        self::assertTrue($attr->isSecret());
    }

    public function test_the_confidential_extension_round_trips_through_the_description_string(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [
                AttributeType::EXTENSION_CONFIDENTIAL => [AttributeType::EXTENSION_ENABLED_VALUE],
            ],
        );

        self::assertSame(
            "( 2.5.4.35 NAME 'userPassword' X-CONFIDENTIAL 'TRUE' )",
            $attr->toDescriptionString(),
        );
    }

    public function test_an_attribute_declares_no_value_cap_by_default(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.13',
            names: ['description'],
        );

        self::assertNull($attr->maxValues());
    }

    #[DataProvider('maxValuesProvider')]
    public function test_the_declared_value_cap_is_read(
        string $declared,
        ?int $expected,
    ): void {
        $attr = new AttributeType(
            oid: '2.5.4.13',
            names: ['description'],
            extensions: [
                AttributeType::EXTENSION_MAX_VALUES => [$declared],
            ],
        );

        self::assertSame(
            $expected,
            $attr->maxValues(),
        );
    }

    /**
     * @return array<string, array{string, int|null}>
     */
    public static function maxValuesProvider(): array
    {
        return [
            'a cap' => ['250', 250],
            'one' => ['1', 1],
            'zero lifts the cap' => ['0', AttributeType::EXTENSION_UNLIMITED_VALUES],
            'not a number' => ['many', null],
            'negative' => ['-5', null],
            'not a whole number' => ['2.5', null],
            'empty' => ['', null],
        ];
    }

    public function test_the_value_cap_round_trips_through_the_description_string(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.13',
            names: ['description'],
            extensions: [
                AttributeType::EXTENSION_MAX_VALUES => ['250'],
            ],
        );

        self::assertSame(
            "( 2.5.4.13 NAME 'description' X-MAX-VALUES '250' )",
            $attr->toDescriptionString(),
        );
    }

    public function test_an_attribute_declares_no_value_size_by_default(): void
    {
        $attr = new AttributeType(
            oid: '2.5.4.13',
            names: ['description'],
        );

        self::assertNull($attr->maxValueBytes());
    }

    #[DataProvider('maxValuesProvider')]
    public function test_the_declared_value_size_is_read(
        string $declared,
        ?int $expected,
    ): void {
        $attr = new AttributeType(
            oid: '2.5.4.13',
            names: ['description'],
            extensions: [
                AttributeType::EXTENSION_MAX_VALUE_BYTES => [$declared],
            ],
        );

        self::assertSame(
            $expected,
            $attr->maxValueBytes(),
        );
    }

    public function test_the_value_size_round_trips_through_the_description_string(): void
    {
        $attr = new AttributeType(
            oid: '0.9.2342.19200300.100.1.60',
            names: ['jpegPhoto'],
            extensions: [
                AttributeType::EXTENSION_MAX_VALUE_BYTES => ['1048576'],
            ],
        );

        self::assertSame(
            "( 0.9.2342.19200300.100.1.60 NAME 'jpegPhoto' X-MAX-VALUE-BYTES '1048576' )",
            $attr->toDescriptionString(),
        );
    }
}

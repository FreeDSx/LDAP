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

namespace Tests\Unit\FreeDSx\Ldap\Schema\Matching;

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\ObjectIdentifierComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\OctetStringComparator;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Matching\IndexableComparatorInterface;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use PHPUnit\Framework\TestCase;

final class EqualityComparatorResolverTest extends TestCase
{
    private CaseIgnoreComparator $default;

    private OctetStringComparator $undefined;

    private EqualityComparatorResolver $subject;

    protected function setUp(): void
    {
        $this->default = new CaseIgnoreComparator();
        $this->undefined = new OctetStringComparator();
        $this->subject = new EqualityComparatorResolver(
            SchemaResource::Core->load(),
            $this->default,
            $this->undefined,
        );
    }

    public function test_it_resolves_the_comparator_of_the_types_equality_rule(): void
    {
        self::assertInstanceOf(
            ObjectIdentifierComparator::class,
            $this->subject->for('objectClass'),
        );
    }

    public function test_it_resolves_the_same_comparator_however_the_type_is_spelled(): void
    {
        self::assertSame(
            $this->subject->for('objectClass'),
            $this->subject->for('OBJECTCLASS;x-tag'),
        );
    }

    public function test_a_type_with_no_equality_rule_falls_back_to_the_default(): void
    {
        self::assertSame(
            $this->default,
            $this->subject->for('telexNumber'),
        );
    }

    public function test_an_undefined_type_compares_by_its_octets(): void
    {
        self::assertSame(
            $this->undefined,
            $this->subject->for('undefinedType;x-tag'),
        );
    }

    public function test_a_binary_type_with_no_equality_rule_compares_by_its_octets(): void
    {
        self::assertSame(
            $this->undefined,
            $this->subject->for('jpegPhoto;x-tag'),
        );
    }

    public function test_a_binary_type_whose_equality_rule_has_no_comparator_compares_by_its_octets(): void
    {
        $subject = new EqualityComparatorResolver(
            (new Schema())->addAttributeType(new AttributeType(
                oid: '1.2.3.40',
                names: ['gadgetCertificate'],
                equalityOid: '2.5.13.34',
                syntaxOid: SyntaxOid::OID_CERTIFICATE,
            )),
            $this->default,
            $this->undefined,
        );

        self::assertSame(
            $this->undefined,
            $subject->for('gadgetCertificate'),
        );
    }

    public function test_two_photos_differing_only_in_letter_case_are_distinct(): void
    {
        self::assertFalse($this->subject->for('jpegPhoto')->equals(
            "\xFF\xD8JFIF ABC  def",
            "\xFF\xD8JFIF abc def",
        ));
    }

    public function test_keying_a_binary_value_with_no_equality_rule_copies_nothing(): void
    {
        $value = str_repeat(
            "\u{FDFA}",
            350_000,
        );
        $comparator = $this->subject->for('jpegPhoto');
        self::assertInstanceOf(
            IndexableComparatorInterface::class,
            $comparator,
        );

        memory_reset_peak_usage();
        $before = memory_get_usage();
        $key = $comparator->indexKey($value);

        self::assertLessThan(
            intdiv(
                strlen($value),
                2,
            ),
            memory_get_peak_usage() - $before,
        );
        self::assertSame(
            $value,
            $key,
        );
    }

    public function test_a_derived_type_the_schema_omits_falls_back_to_the_default(): void
    {
        $subject = new EqualityComparatorResolver(
            new Schema(),
            $this->default,
            $this->undefined,
        );

        self::assertSame(
            [$this->default, $this->default],
            [
                $subject->for('entryDN'),
                $subject->for('hasSubordinates'),
            ],
        );
    }

    public function test_a_type_still_resolves_after_more_types_than_are_remembered(): void
    {
        self::assertInstanceOf(
            ObjectIdentifierComparator::class,
            $this->subject->for('objectClass'),
        );

        for ($i = 0; $i < 1100; $i++) {
            self::assertSame(
                $this->undefined,
                $this->subject->for("undefinedType{$i}"),
            );
        }

        self::assertInstanceOf(
            ObjectIdentifierComparator::class,
            $this->subject->for('objectClass'),
        );
    }
}

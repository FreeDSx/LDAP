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

namespace Tests\Unit\FreeDSx\Ldap\Schema\Validation\Check;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Definition\ObjectClassType;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\Check\ValueSizeCheck;
use FreeDSx\Ldap\Schema\Validation\ObjectClassChain;
use FreeDSx\Ldap\Schema\Validation\RuleViolation;
use FreeDSx\Ldap\Schema\Validation\SchemaRule;
use FreeDSx\Ldap\Schema\Validation\SchemaWrite;
use FreeDSx\Ldap\Schema\Validation\ValueSizeLimits;
use PHPUnit\Framework\TestCase;

use function str_repeat;

final class ValueSizeCheckTest extends TestCase
{
    private Schema $schema;

    private ValueSizeCheck $subject;

    protected function setUp(): void
    {
        $this->schema = (new Schema())
            ->addAttributeType(new AttributeType(
                '1.5',
                ['objectClass'],
                syntaxOid: SyntaxOid::OID_OID,
            ))
            ->addAttributeType(new AttributeType(
                '1.30',
                ['gadgetPlain'],
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
            ))
            ->addAttributeType(new AttributeType(
                '1.31',
                ['gadgetStricter'],
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                extensions: [AttributeType::EXTENSION_MAX_VALUE_BYTES => ['4']],
            ))
            ->addAttributeType(new AttributeType(
                '1.32',
                ['gadgetLooser'],
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                extensions: [AttributeType::EXTENSION_MAX_VALUE_BYTES => ['20']],
            ))
            ->addAttributeType(new AttributeType(
                '1.33',
                ['gadgetUnbounded'],
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                extensions: [AttributeType::EXTENSION_MAX_VALUE_BYTES => ['0']],
            ))
            ->addObjectClass(new ObjectClass(
                '2.30',
                ['gadget'],
                ObjectClassType::StructuralClass,
                must: ['objectClass'],
                may: [
                    'gadgetPlain',
                    'gadgetStricter',
                    'gadgetLooser',
                    'gadgetUnbounded',
                ],
            ));
        $this->subject = new ValueSizeCheck(new ValueSizeLimits(
            $this->schema,
            10,
        ));
    }

    public function test_an_add_of_a_value_beyond_the_default_size_is_refused(): void
    {
        self::assertEquals(
            [self::violation('A value of attribute "gadgetPlain" is 11 bytes, which is beyond the limit of 10.')],
            $this->check(SchemaWrite::add($this->gadgetEntry(new Attribute(
                'gadgetPlain',
                self::bytes(11),
            )))),
        );
    }

    public function test_an_add_of_a_value_at_the_default_size_passes(): void
    {
        self::assertSame(
            [],
            $this->check(SchemaWrite::add($this->gadgetEntry(new Attribute(
                'gadgetPlain',
                self::bytes(10),
            )))),
        );
    }

    public function test_a_type_declaring_a_stricter_size_is_refused_below_the_default(): void
    {
        self::assertEquals(
            [self::violation('A value of attribute "gadgetStricter" is 5 bytes, which is beyond the limit of 4.')],
            $this->check(SchemaWrite::add($this->gadgetEntry(new Attribute(
                'gadgetStricter',
                self::bytes(5),
            )))),
        );
    }

    public function test_a_type_declaring_a_looser_size_passes_above_the_default(): void
    {
        self::assertSame(
            [],
            $this->check(SchemaWrite::add($this->gadgetEntry(new Attribute(
                'gadgetLooser',
                self::bytes(20),
            )))),
        );
    }

    public function test_a_type_declaring_a_looser_size_is_still_refused_beyond_it(): void
    {
        self::assertEquals(
            [self::violation('A value of attribute "gadgetLooser" is 21 bytes, which is beyond the limit of 20.')],
            $this->check(SchemaWrite::add($this->gadgetEntry(new Attribute(
                'gadgetLooser',
                self::bytes(21),
            )))),
        );
    }

    public function test_a_type_declaring_a_zero_size_is_unbounded(): void
    {
        self::assertSame(
            [],
            $this->check(SchemaWrite::add($this->gadgetEntry(new Attribute(
                'gadgetUnbounded',
                self::bytes(5000),
            )))),
        );
    }

    public function test_an_option_bearing_form_is_held_to_the_size_of_the_type_it_subtypes(): void
    {
        self::assertEquals(
            [self::violation('A value of attribute "gadgetStricter" is 5 bytes, which is beyond the limit of 4.')],
            $this->check(SchemaWrite::add($this->gadgetEntry(new Attribute(
                'gadgetStricter;lang-en',
                self::bytes(5),
            )))),
        );
    }

    public function test_a_modify_adding_a_value_beyond_the_size_is_refused(): void
    {
        $write = SchemaWrite::modify(
            $this->gadgetEntry(new Attribute(
                'gadgetPlain',
                self::bytes(11),
            )),
            [Change::add(
                'gadgetPlain',
                self::bytes(11),
            )],
        );

        self::assertEquals(
            [self::violation('A value of attribute "gadgetPlain" is 11 bytes, which is beyond the limit of 10.')],
            $this->check($write),
        );
    }

    public function test_a_modify_replacing_with_a_value_beyond_the_size_is_refused(): void
    {
        $write = SchemaWrite::modify(
            $this->gadgetEntry(new Attribute(
                'gadgetPlain',
                self::bytes(11),
            )),
            [Change::replace(
                'gadgetPlain',
                self::bytes(11),
            )],
        );

        self::assertEquals(
            [self::violation('A value of attribute "gadgetPlain" is 11 bytes, which is beyond the limit of 10.')],
            $this->check($write),
        );
    }

    public function test_a_modify_leaves_a_value_stored_beyond_the_size_alone(): void
    {
        $write = SchemaWrite::modify(
            $this->gadgetEntry(
                new Attribute(
                    'gadgetPlain',
                    self::bytes(50),
                ),
                new Attribute(
                    'gadgetLooser',
                    'small',
                ),
            ),
            [Change::add(
                'gadgetLooser',
                'small',
            )],
        );

        self::assertSame(
            [],
            $this->check($write),
        );
    }

    public function test_a_modify_deleting_a_value_beyond_the_size_passes(): void
    {
        $write = SchemaWrite::modify(
            $this->gadgetEntry(),
            [Change::delete(
                'gadgetPlain',
                self::bytes(50),
            )],
        );

        self::assertSame(
            [],
            $this->check($write),
        );
    }

    public function test_a_rename_to_an_rdn_value_beyond_the_size_is_refused(): void
    {
        $entry = new Entry(
            new Dn('gadgetPlain=' . self::bytes(11) . ',dc=example,dc=com'),
            new Attribute(
                'objectClass',
                'gadget',
            ),
        );

        self::assertEquals(
            [self::violation('A value of attribute "gadgetPlain" is 11 bytes, which is beyond the limit of 10.')],
            $this->check(SchemaWrite::modifyDn($entry)),
        );
    }

    public function test_a_rename_measures_an_rdn_value_as_it_is_stored_rather_than_escaped(): void
    {
        $entry = new Entry(
            new Dn('gadgetPlain=a\,b\,c\,d\,e,dc=example,dc=com'),
            new Attribute(
                'objectClass',
                'gadget',
            ),
        );

        self::assertSame(
            [],
            $this->check(SchemaWrite::modifyDn($entry)),
        );
    }

    /**
     * @return list<RuleViolation>
     */
    private function check(SchemaWrite $write): array
    {
        return $this->subject->check(
            $write,
            ObjectClassChain::forEntry(
                $this->schema,
                $write->entry,
            ),
        );
    }

    private function gadgetEntry(Attribute ...$attributes): Entry
    {
        return new Entry(
            new Dn('cn=gadget,dc=example,dc=com'),
            new Attribute(
                'objectClass',
                'gadget',
            ),
            ...$attributes,
        );
    }

    private static function bytes(int $count): string
    {
        return str_repeat(
            'v',
            $count,
        );
    }

    private static function violation(string $message): RuleViolation
    {
        return new RuleViolation(
            SchemaRule::ValueSize,
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $message,
        );
    }
}

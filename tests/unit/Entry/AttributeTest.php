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

namespace Tests\Unit\FreeDSx\Ldap\Entry;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Option;
use FreeDSx\Ldap\Entry\Options;
use PHPUnit\Framework\TestCase;

class AttributeTest extends TestCase
{
    private Attribute $subject;

    protected function setUp(): void
    {
        $this->subject = new Attribute(
            'cn',
            'foo',
            'bar',
        );
    }

    public function test_it_should_get_the_name(): void
    {
        self::assertSame('cn', $this->subject->getName());

        $this->subject->getOptions()->add('foo');

        self::assertSame(
            'cn',
            $this->subject->getName(),
        );
    }

    public function test_it_should_get_the_complete_attribute_description(): void
    {
        self::assertSame(
            'cn',
            $this->subject->getDescription(),
        );

        $this->subject->getOptions()->add('foo');

        self::assertSame(
            'cn;foo',
            $this->subject->getDescription(),
        );
    }

    public function test_the_description_is_the_same_before_and_after_its_options_are_parsed(): void
    {
        $attribute = new Attribute('userCertificate;binary;;lang-EN');
        $before = $attribute->getDescription();
        $attribute->getName();

        self::assertSame(
            'userCertificate;binary;;lang-EN',
            $before,
        );
        self::assertSame(
            $before,
            $attribute->getDescription(),
        );
    }

    public function test_the_description_follows_a_change_to_its_options(): void
    {
        $attribute = new Attribute('userCertificate;binary');
        $attribute->getOptions()->add('lang-en');

        self::assertSame(
            'userCertificate;binary;lang-en',
            $attribute->getDescription(),
        );
    }

    public function test_it_should_return_false_for_hasOptions_when_there_are_none(): void
    {
        self::assertFalse($this->subject->hasOptions());
    }

    public function test_it_should_get_options(): void
    {
        self::assertEquals(
            new Options(),
            $this->subject->getOptions(),
        );
    }

    public function test_it_should_get_the_values(): void
    {
        self::assertSame(
            ['foo', 'bar'],
            $this->subject->getValues(),
        );
    }

    public function test_it_should_get_the_first_value_if_it_exists(): void
    {
        self::assertSame(
            'foo',
            $this->subject->firstValue(),
        );
    }

    public function test_it_should_get_the_last_value_if_it_exists(): void
    {
        self::assertSame(
            'bar',
            $this->subject->lastValue(),
        );
    }

    public function test_it_should_get_null_if_the_first_value_does_not_exist(): void
    {
        $this->subject = new Attribute('foo');

        self::assertNull($this->subject->firstValue());
        ;
    }

    public function test_it_should_get_null_if_the_last_value_does_not_exist(): void
    {
        $this->subject = new Attribute('foo');

        self::assertNull($this->subject->lastValue());
    }

    public function test_it_should_have_a_string_representation(): void
    {
        self::assertSame(
            'foo, bar',
            (string) $this->subject,
        );
    }

    public function test_it_should_get_a_count_of_values(): void
    {
        self::assertCount(
            2,
            $this->subject,
        );
    }

    public function test_it_should_add_values(): void
    {
        $this->subject->add('foobar', 'meh');

        self::assertSame(
            ['foo', 'bar', 'foobar', 'meh'],
            $this->subject->getValues(),
        );
    }

    public function test_it_should_remove_values(): void
    {
        $this->subject->remove('bar');

        self::assertSame(
            ['foo'],
            $this->subject->getValues(),
        );
    }

    public function test_removing_the_first_value_reindexes_the_list(): void
    {
        $this->subject->remove('foo');

        self::assertSame(
            ['bar'],
            $this->subject->getValues(),
        );
        self::assertSame(
            'bar',
            $this->subject->firstValue(),
        );
    }

    public function test_removing_a_value_removes_one_occurrence_per_listed_value(): void
    {
        $subject = new Attribute(
            'cn',
            'foo',
            'foo',
            'bar',
        );

        $subject->removeValues(['foo']);

        self::assertSame(
            ['foo', 'bar'],
            $subject->getValues(),
        );
    }

    public function test_removing_values_case_insensitively_removes_every_match(): void
    {
        $subject = new Attribute(
            'cn',
            'FOO',
            'foo',
            'bar',
        );

        $subject->removeValues(
            ['foo'],
            false,
        );

        self::assertSame(
            ['bar'],
            $subject->getValues(),
        );
    }

    public function test_removing_values_case_insensitively_leaves_high_byte_values_untouched(): void
    {
        $subject = new Attribute(
            'cn',
            "\xc3\x89cole",
        );

        $subject->removeValues(
            ["\xc3\xa9cole"],
            false,
        );

        self::assertSame(
            ["\xc3\x89cole"],
            $subject->getValues(),
        );
    }

    public function test_it_should_set_values(): void
    {
        $this->subject->set('foo');

        self::assertSame(
            ['foo'],
            $this->subject->getValues(),
        );
    }

    public function test_it_should_reset_values(): void
    {
        $this->subject->reset();

        self::assertEmpty($this->subject->getValues());
    }

    public function test_it_should_check_if_a_value_exists(): void
    {
        self::assertTrue($this->subject->has('foo'));
        self::assertFalse($this->subject->has('bleh'));
    }

    public function test_has_case_insensitive_matches_existing_value(): void
    {
        self::assertTrue($this->subject->has('foo', caseSensitive: false));
        self::assertTrue($this->subject->has('FOO', caseSensitive: false));
        self::assertTrue($this->subject->has('Foo', caseSensitive: false));
    }

    public function test_has_case_insensitive_returns_false_for_unknown_value(): void
    {
        self::assertFalse($this->subject->has('bleh', caseSensitive: false));
        self::assertFalse($this->subject->has('BLEH', caseSensitive: false));
    }

    public function test_has_defaults_to_byte_exact(): void
    {
        self::assertFalse($this->subject->has('FOO'));
    }

    public function test_it_should_check_if_it_equals_another_attribute(): void
    {
        self::assertTrue($this->subject->equals(new Attribute('cn')));
        self::assertTrue($this->subject->equals(new Attribute('CN')));
        self::assertFalse($this->subject->equals(new Attribute('foo')));
    }

    public function test_it_should_check_if_it_equals_another_attribute_with_options(): void
    {
        self::assertFalse($this->subject->equals(new Attribute('cn;foo')));

        $this->subject->getOptions()->add('foo');

        self::assertTrue($this->subject->equals(new Attribute('cn;foo')));
    }

    public function test_it_should_be_check_equality_with_the_name_only_by_default(): void
    {
        $this->subject->getOptions()->add('foo');

        self::assertTrue($this->subject->equals(new Attribute('cn')));
    }

    public function test_it_should_be_check_equality_with_name_and_options_when_strict_is_set(): void
    {
        $this->subject->getOptions()->add('foo');

        self::assertFalse($this->subject->equals(new Attribute('cn'), true));
        ;
    }

    public function test_it_should_escape_a_value(): void
    {
        self::assertSame(
            '\28foo=\2a\5cbar\29\00',
            Attribute::escape("(foo=*\bar)\x00"),
        );
    }

    public function test_it_should_escape_a_value_to_complete_hex(): void
    {
        self::assertSame(
            '\66\6f\6f\62\61\72',
            Attribute::escapeAll("foobar"),
        );
    }

    public function test_it_should_ignore_an_empty_value_when_escaping(): void
    {
        self::assertSame(
            '',
            Attribute::escape(''),
        );
    }

    public function test_it_should_escape_a_value_that_looks_hex_encoded(): void
    {
        self::assertSame(
            '\5c66\5c6f\5c6f',
            Attribute::escape('\66\6f\6f'),
        );
    }

    public function test_it_should_escape_all_characters_of_a_value_that_looks_hex_encoded(): void
    {
        self::assertSame(
            '\5c\36\36',
            Attribute::escapeAll('\66'),
        );
    }

    public function test_it_should_ignore_an_empty_value_when_escaping_all_characters(): void
    {
        self::assertSame(
            '',
            Attribute::escapeAll(''),
        );
    }

    public function test_it_should_parse_options_in_the_attribute(): void
    {
        $this->subject = new Attribute(
            'foo;lang-en-us',
            'bar',
        );

        self::assertSame(
            'foo',
            $this->subject->getName(),
        );
        self::assertEquals(
            new Options(new Option('lang-en-us')),
            $this->subject->getOptions(),
        );
    }

    public function test_an_empty_option_strictly_equals_the_plain_name(): void
    {
        self::assertTrue($this->subject->equals(
            new Attribute('CN;'),
            true,
        ));
    }
}

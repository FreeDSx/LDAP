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

use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\InvalidDnSyntaxException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class RdnTest extends TestCase
{
    private Rdn $subject;

    protected function setUp(): void
    {
        $this->subject = new Rdn(
            'cn',
            'foo',
        );
    }

    public function test_it_should_get_the_name(): void
    {
        self::assertSame(
            'cn',
            $this->subject->getName(),
        );
    }

    public function test_it_should_get_the_value(): void
    {
        self::assertSame(
            'foo',
            $this->subject->getValue(),
        );
    }

    public function test_it_should_get_the_string_representation(): void
    {
        self::assertSame(
            'cn=foo',
            $this->subject->toString(),
        );
    }

    public function test_it_should_get_whether_it_is_multivalued(): void
    {
        self::assertFalse($this->subject->isMultivalued());
    }

    public function test_it_should_be_created_from_a_string_rdn(): void
    {
        $this->subject = Rdn::create('cn=foobar');

        self::assertSame(
            'cn',
            $this->subject->getName(),
        );
        self::assertSame(
            'foobar',
            $this->subject->getValue(),
        );
    }

    public function test_it_should_error_when_constructing_an_rdn_that_is_invalid(): void
    {
        $this->expectException(InvalidArgumentException::class);

        Rdn::create('foobar');
    }

    public function test_it_should_escape_an_rdn_value_with_leading_and_trailing_spaces(): void
    {
        self::assertSame(
            '\20foo\2c= bar\20',
            Rdn::escape(' foo,= bar '),
        );
    }

    public function test_it_should_escape_an_rdn_value_with_a_leading_pound_sign(): void
    {
        self::assertSame(
            '\23 foo\20',
            Rdn::escape('# foo '),
        );
    }

    public function test_it_should_escape_required_values(): void
    {
        self::assertSame(
            '\5cfoo \2b \22bar\22\2c \3e bar \3c foo\3b',
            Rdn::escape('\foo + "bar", > bar < foo;'),
        );
    }

    public function test_it_should_escape_a_value_that_looks_hex_encoded(): void
    {
        self::assertSame(
            '\5c2c',
            Rdn::escape('\2c'),
        );
    }

    public function test_it_should_leave_an_empty_value_empty(): void
    {
        self::assertSame(
            '',
            Rdn::escape(''),
        );
    }

    public function test_it_should_escape_all_characters(): void
    {
        self::assertSame(
            '\23\20\66\6f\6f\20',
            Rdn::escapeAll('# foo '),
        );
    }

    public function test_it_should_unescape_a_hex_pair(): void
    {
        self::assertSame(
            'Smith, John',
            Rdn::unescape('Smith\2C John'),
        );
    }

    public function test_it_should_unescape_a_backslash_before_a_single_character(): void
    {
        self::assertSame(
            'Smith, John',
            Rdn::unescape('Smith\, John'),
        );
    }

    public function test_it_should_leave_an_unescaped_value_untouched(): void
    {
        self::assertSame(
            'Plain Name',
            Rdn::unescape('Plain Name'),
        );
    }

    public function test_it_should_round_trip_an_escaped_value(): void
    {
        $value = '\foo + "bar", > bar < foo;';

        self::assertSame(
            $value,
            Rdn::unescape(Rdn::escape($value)),
        );
    }

    public function test_has_returns_true_for_the_primary_component(): void
    {
        self::assertTrue($this->subject->has('cn'));
    }

    public function test_has_is_case_insensitive_on_the_attribute_name(): void
    {
        self::assertTrue($this->subject->has('CN'));
    }

    public function test_has_returns_false_when_no_component_matches(): void
    {
        self::assertFalse($this->subject->has('uid'));
    }

    public function test_has_finds_additional_multivalued_components(): void
    {
        $rdn = Rdn::create('cn=alice+uid=asmith');

        self::assertTrue($rdn->has('uid'));
    }

    public function test_get_value_of_returns_the_primary_component_value(): void
    {
        self::assertSame(
            'foo',
            $this->subject->getValueOf('cn'),
        );
    }

    public function test_get_value_of_is_case_insensitive_on_the_attribute_name(): void
    {
        self::assertSame(
            'foo',
            $this->subject->getValueOf('CN'),
        );
    }

    public function test_get_value_of_returns_null_when_no_component_matches(): void
    {
        self::assertNull($this->subject->getValueOf('uid'));
    }

    public function test_get_value_of_returns_additional_multivalued_component_value(): void
    {
        $rdn = Rdn::create('cn=alice+uid=asmith');

        self::assertSame(
            'asmith',
            $rdn->getValueOf('uid'),
        );
    }

    /**
     * A doubled backslash escapes itself, so the comma after it is a real separator the guard must catch.
     */
    public function test_an_escaped_backslash_does_not_hide_an_unescaped_comma(): void
    {
        self::assertTrue(
            Rdn::create('cn=Smith\\\\, John')->hasUnescapedComma(),
        );
    }

    public function test_an_escaped_comma_is_not_reported_as_unescaped(): void
    {
        self::assertFalse(
            Rdn::create('cn=Smith\\, John')->hasUnescapedComma(),
        );
    }

    public function test_an_escaped_backslash_ends_the_component_at_the_following_plus(): void
    {
        $rdn = Rdn::create('cn=alice\\\\+uid=asmith');

        self::assertSame(
            'asmith',
            $rdn->getValueOf('uid'),
        );
    }

    #[DataProvider('danglingBackslashRdnProvider')]
    public function test_it_rejects_a_dangling_trailing_backslash(string $rdn): void
    {
        $this->expectException(InvalidDnSyntaxException::class);

        Rdn::create($rdn);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function danglingBackslashRdnProvider(): iterable
    {
        yield 'single trailing backslash' => ['cn=bob\\'];
        yield 'three trailing backslashes' => ['cn=bob\\\\\\'];
        yield 'hex-escaped backslash followed by trailing backslash' => ['cn=bob\\5c\\'];
        yield 'multivalued rdn with trailing backslash' => ['cn=alice\\\\+uid=bob\\'];
    }

    public function test_it_accepts_an_even_number_of_trailing_backslashes(): void
    {
        $rdn = Rdn::create('cn=bob\\\\');

        self::assertSame(
            'bob\\\\',
            $rdn->getValue(),
        );
    }
}

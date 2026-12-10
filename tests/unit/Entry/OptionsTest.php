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

use FreeDSx\Ldap\Entry\Option;
use FreeDSx\Ldap\Entry\Options;
use PHPUnit\Framework\TestCase;

class OptionsTest extends TestCase
{
    private Options $subject;

    protected function setUp(): void
    {
        $this->subject = new Options(
            'foo',
            'Bar',
            'lang-en',
            'range=1500-*',
        );
    }

    public function test_it_should_get_the_first_option(): void
    {
        self::assertEquals(
            new Option('foo'),
            $this->subject->first(),
        );
    }

    public function test_it_should_get_the_last_option(): void
    {
        self::assertEquals(
            new Option('range=1500-*'),
            $this->subject->last(),
        );
    }

    public function test_it_should_return_null_for_the_first_option_when_there_are_none(): void
    {
        $this->subject = new Options();

        self::assertNull($this->subject->first());
    }

    public function test_it_should_return_null_for_the_last_option_when_there_are_none(): void
    {
        $this->subject = new Options();

        self::assertNull($this->subject->last());
    }

    public function test_it_should_get_a_semi_colon_separated_string_representation_calling_toString(): void
    {
        self::assertSame(
            'foo;Bar;lang-en;range=1500-*',
            $this->subject->toString(),
        );
    }

    public function test_it_should_sort_and_lowercase_the_string_representation_if_requested(): void
    {
        self::assertSame(
            'bar;foo;lang-en;range=1500-*',
            $this->subject->toString(true),
        );
    }

    public function test_it_should_sort_the_same_regardless_of_case_or_order(): void
    {
        self::assertSame(
            (new Options('lang-en', 'lang-DE'))->toString(true),
            (new Options('lang-EN', 'lang-de'))->toString(true),
        );
    }

    public function test_it_should_sort_numeric_options_the_same_regardless_of_order(): void
    {
        $ascending = new Options(
            '1',
            '01',
            '10',
            '9',
            '1a',
        );
        $shuffled = new Options(
            '9',
            '1a',
            '01',
            '10',
            '1',
        );

        self::assertSame(
            $ascending->toString(true),
            $shuffled->toString(true),
        );
    }

    public function test_it_should_sort_the_same_whether_or_not_an_option_was_read_first(): void
    {
        $warmed = new Options('lang-en', 'lang-DE');
        $warmed->has('lang-en');

        self::assertSame(
            (new Options('lang-en', 'lang-DE'))->toString(true),
            $warmed->toString(true),
        );
    }

    public function test_it_should_have_a_string_representation(): void
    {
        self::assertSame(
            'foo;Bar;lang-en;range=1500-*',
            (string) $this->subject,
        );
    }

    public function test_it_should_get_the_count(): void
    {
        self::assertCount(
            4,
            $this->subject,
        );
    }

    public function test_it_should_get_an_array_of_options_if_requested(): void
    {
        self::assertEquals(
            [
                new Option('foo'),
                new Option('Bar'),
                new Option('lang-en'),
                new Option('range=1500-*'),
            ],
            $this->subject->toArray(),
        );
    }

    public function test_it_should_add_an_option(): void
    {
        $this->subject->add('x-bar');

        self::assertTrue($this->subject->has('x-bar'));
        ;
    }

    public function test_it_should_remove_an_option(): void
    {
        $this->subject->remove('foo');

        self::assertFalse($this->subject->has('foo'));
    }

    public function test_it_should_set_the_options(): void
    {
        $this->subject->set('foo');

        self::assertCount(
            1,
            $this->subject,
        );
    }

    public function test_it_should_check_for_an_option(): void
    {
        self::assertTrue($this->subject->has('foo'));
        self::assertFalse($this->subject->has('x-foo'));
    }

    public function test_no_options_have_an_empty_string_representation(): void
    {
        self::assertSame(
            '',
            (new Options())->toString(true),
        );
    }

    public function test_a_single_option_is_lowercased_when_requested(): void
    {
        self::assertSame(
            'lang-en',
            (new Options('Lang-EN'))->toString(true),
        );
    }

    public function test_the_option_left_after_a_removal_is_represented(): void
    {
        $this->subject->remove(
            'foo',
            'Bar',
            'lang-en',
        );

        self::assertSame(
            'range=1500-*',
            $this->subject->toString(),
        );
    }
}

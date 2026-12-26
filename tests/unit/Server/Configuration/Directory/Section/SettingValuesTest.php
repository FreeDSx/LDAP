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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Section;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SettingValuesTest extends TestCase
{
    public function test_a_setting_the_entry_does_not_hold_is_null(): void
    {
        $values = $this->valuesOf([]);

        self::assertSame(
            [null, null, null, null, null],
            [
                $values->dn('freeDSxName'),
                $values->boolean('freeDSxFlag'),
                $values->nonNegativeInteger('freeDSxCount'),
                $values->positiveInteger('freeDSxCount'),
                $values->word(
                    'freeDSxMode',
                    ['one', 'two'],
                ),
            ],
        );
    }

    public function test_a_boolean_is_read_whatever_its_case(): void
    {
        $values = $this->valuesOf([
            'freeDSxOn' => ['true'],
            'freeDSxOff' => ['False'],
        ]);

        self::assertSame(
            [true, false],
            [
                $values->boolean('freeDSxOn'),
                $values->boolean('freeDSxOff'),
            ],
        );
    }

    public function test_a_boolean_is_stored_in_upper_case(): void
    {
        self::assertSame(
            ['TRUE', 'FALSE'],
            [
                SettingValues::fromBoolean(true),
                SettingValues::fromBoolean(false),
            ],
        );
    }

    public function test_zero_is_a_non_negative_integer(): void
    {
        self::assertSame(
            0,
            $this->valuesOf(['freeDSxCount' => ['0']])->nonNegativeInteger('freeDSxCount'),
        );
    }

    public function test_one_is_a_positive_integer(): void
    {
        self::assertSame(
            1,
            $this->valuesOf(['freeDSxCount' => ['1']])->positiveInteger('freeDSxCount'),
        );
    }

    public function test_a_word_is_returned_as_the_list_spells_it(): void
    {
        self::assertSame(
            'credentialBind',
            $this->valuesOf(['freeDSxMode' => ['CREDENTIALBIND']])->word(
                'freeDSxMode',
                ['none', 'credentialBind'],
            ),
        );
    }

    public function test_an_unknown_word_is_refused_listing_the_words_it_may_hold(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            'The attribute "freeDSxMode" must hold one of none, credentialBind or allOperations.',
        );

        $this->valuesOf(['freeDSxMode' => ['tls']])->word(
            'freeDSxMode',
            ['none', 'credentialBind', 'allOperations'],
        );
    }

    public function test_every_word_is_returned_as_the_list_spells_it(): void
    {
        self::assertSame(
            ['bind', 'search'],
            $this->valuesOf(['freeDSxMode' => ['BIND', 'search']])->words(
                'freeDSxMode',
                ['search', 'bind', 'add'],
            ),
        );
    }

    public function test_a_setting_the_entry_does_not_hold_has_no_words(): void
    {
        self::assertSame(
            [],
            $this->valuesOf([])->words(
                'freeDSxMode',
                ['search', 'bind'],
            ),
        );
    }

    public function test_an_unknown_word_among_several_is_refused_listing_the_words_they_may_be(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The attribute "freeDSxMode" must hold only values of search, bind or add.');

        $this->valuesOf(['freeDSxMode' => ['bind', 'compare']])->words(
            'freeDSxMode',
            ['search', 'bind', 'add'],
        );
    }

    public function test_every_dn_is_read_as_it_is_stored(): void
    {
        self::assertSame(
            ['cn=Admin,dc=foo,dc=bar', 'cn=other,dc=foo,dc=bar'],
            $this->valuesOf(['freeDSxName' => ['cn=Admin,dc=foo,dc=bar', 'cn=other,dc=foo,dc=bar']])
                ->dnValues('freeDSxName'),
        );
    }

    public function test_a_setting_the_entry_does_not_hold_has_no_dn_values(): void
    {
        self::assertSame(
            [],
            $this->valuesOf([])->dnValues('freeDSxName'),
        );
    }

    public function test_a_value_that_is_no_dn_among_several_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The attribute "freeDSxName" must hold only DNs.');

        $this->valuesOf(['freeDSxName' => ['cn=admin,dc=foo,dc=bar', 'admin']])->dnValues('freeDSxName');
    }

    public function test_a_dn_is_read_as_it_is_stored(): void
    {
        self::assertSame(
            'cn=Staff,cn=shared',
            $this->valuesOf(['freeDSxName' => ['cn=Staff,cn=shared']])
                ->dn('freeDSxName')
                ?->toString(),
        );
    }

    public function test_a_value_that_is_not_a_dn_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('freeDSxName');

        $this->valuesOf(['freeDSxName' => ['staff']])->dn('freeDSxName');
    }

    public function test_a_value_that_is_not_a_boolean_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('freeDSxFlag');

        $this->valuesOf(['freeDSxFlag' => ['yes']])->boolean('freeDSxFlag');
    }

    public function test_a_negative_number_is_not_a_non_negative_integer(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('freeDSxCount');

        $this->valuesOf(['freeDSxCount' => ['-1']])->nonNegativeInteger('freeDSxCount');
    }

    public function test_zero_is_not_a_positive_integer(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('freeDSxCount');

        $this->valuesOf(['freeDSxCount' => ['0']])->positiveInteger('freeDSxCount');
    }

    #[DataProvider('zeroOrAtLeastTenProvider')]
    public function test_zero_and_the_minimum_are_each_accepted(int $number): void
    {
        self::assertSame(
            $number,
            $this->valuesOf(['freeDSxCount' => [(string) $number]])->zeroOrAtLeast(
                'freeDSxCount',
                10,
            ),
        );
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function zeroOrAtLeastTenProvider(): iterable
    {
        yield 'zero' => [0];
        yield 'the minimum' => [10];
    }

    public function test_a_number_between_zero_and_the_minimum_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('zero, or one whole number of 10 or more');

        $this->valuesOf(['freeDSxCount' => ['9']])->zeroOrAtLeast(
            'freeDSxCount',
            10,
        );
    }

    public function test_a_second_value_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('freeDSxCount');

        $this->valuesOf(['freeDSxCount' => ['1', '2']])->nonNegativeInteger('freeDSxCount');
    }

    public function test_a_refused_value_is_left_out_of_the_message(): void
    {
        try {
            $this->valuesOf(['freeDSxCount' => ['secret-12345']])->positiveInteger('freeDSxCount');
            self::fail('A value that is not a number should have been refused.');
        } catch (InvalidArgumentException $e) {
            self::assertStringNotContainsString(
                'secret-12345',
                $e->getMessage(),
            );
        }
    }

    /**
     * @param array<string, list<string>> $settings
     */
    private function valuesOf(array $settings): SettingValues
    {
        return new SettingValues(Entry::fromArray(
            'cn=section,cn=config',
            $settings,
        ));
    }
}

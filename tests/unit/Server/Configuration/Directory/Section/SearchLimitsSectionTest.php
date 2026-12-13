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
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRule;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRules;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SearchLimitsSectionTest extends TestCase
{
    private SearchLimitsSection $subject;

    protected function setUp(): void
    {
        $this->subject = new SearchLimitsSection();
    }

    public function test_it_is_held_in_the_configuration_tree(): void
    {
        self::assertSame(
            ConfigDn::Limits->value,
            $this->subject->dn()->toString(),
        );
    }

    public function test_its_settings_are_every_cap_it_holds(): void
    {
        self::assertSame(
            [
                'freeDSxLimitSize',
                'freeDSxLimitTime',
                'freeDSxLimitPageSize',
                'freeDSxLimitLookthrough',
                'freeDSxLimitPagedLookthrough',
                'freeDSxLimitVlvLookthrough',
                'freeDSxLimitPagingSessions',
                'freeDSxLimitLinkedValues',
            ],
            $this->subject->settings(),
        );
    }

    public function test_every_setting_the_seed_stores_is_one_of_its_settings(): void
    {
        $seed = $this->subject->seed($this->optionsWith(new SearchLimitsConfig(
            maxSearchSize: 1,
            maxSearchTimeLimit: 2,
            maxSearchPageSize: 3,
            maxSearchLookthrough: 4,
            maxSearchPagedLookthrough: 5,
            maxSearchVlvLookthrough: 6,
            maxPagingSessions: 7,
            maxLinkedValues: 8,
        )));

        self::assertSame(
            [],
            array_values(array_diff(
                array_keys(array_diff_key(
                    $seed->toArray(),
                    array_flip(['objectClass', 'cn', 'entryUUID']),
                )),
                $this->subject->settings(),
            )),
        );
    }

    public function test_the_seed_holds_every_configured_cap(): void
    {
        $seed = $this->subject->seed($this->optionsWith(new SearchLimitsConfig(
            maxSearchSize: 1,
            maxSearchTimeLimit: 2,
            maxSearchPageSize: 3,
            maxSearchLookthrough: 4,
            maxSearchPagedLookthrough: 5,
            maxSearchVlvLookthrough: 6,
            maxPagingSessions: 7,
            maxLinkedValues: 8,
        )));

        self::assertSame(
            [
                'freeDSxLimitSize' => ['1'],
                'freeDSxLimitTime' => ['2'],
                'freeDSxLimitPageSize' => ['3'],
                'freeDSxLimitLookthrough' => ['4'],
                'freeDSxLimitPagedLookthrough' => ['5'],
                'freeDSxLimitVlvLookthrough' => ['6'],
                'freeDSxLimitPagingSessions' => ['7'],
                'freeDSxLimitLinkedValues' => ['8'],
            ],
            array_diff_key(
                $seed->toArray(),
                array_flip(['objectClass', 'cn', 'entryUUID']),
            ),
        );
    }

    public function test_the_seed_leaves_out_a_link_cap_that_keeps_the_default_bound(): void
    {
        $seed = $this->subject->seed($this->optionsWith(new SearchLimitsConfig()));

        self::assertFalse($seed->has('freeDSxLimitLinkedValues'));
    }

    public function test_the_seed_is_a_search_limits_entry_in_the_configuration_tree(): void
    {
        self::assertSame(
            ['top', 'freeDSxServerConfig', 'freeDSxLimits'],
            $this->subject->seed($this->optionsWith(new SearchLimitsConfig()))->get('objectClass')?->getValues(),
        );
    }

    public function test_applying_an_entry_serves_its_caps(): void
    {
        $options = $this->optionsWith(new SearchLimitsConfig());

        $this->subject->applyTo(
            $options,
            $this->limitsEntry([
                'freeDSxLimitSize' => ['25'],
                'freeDSxLimitLinkedValues' => ['0'],
            ]),
        );

        self::assertSame(
            [25, 0],
            [
                $options->getSearchLimitsConfig()->getMaxSearchSize(),
                $options->getSearchLimitsConfig()->getMaxLinkedValues(),
            ],
        );
    }

    public function test_applying_an_entry_keeps_the_configured_per_identity_rules(): void
    {
        $rules = new SearchLimitRules([SearchLimitRule::for(
            Subject::anonymous(),
            new SearchLimits(maxSearchSize: 5),
        )]);
        $options = $this->optionsWith(new SearchLimitsConfig(searchLimitRules: $rules));

        $this->subject->applyTo(
            $options,
            $this->limitsEntry(['freeDSxLimitSize' => ['25']]),
        );

        self::assertSame(
            $rules,
            $options->getSearchLimitsConfig()->getSearchLimitRules(),
        );
    }

    public function test_a_cap_the_entry_does_not_hold_takes_its_default_rather_than_the_configured_value(): void
    {
        $options = $this->optionsWith(new SearchLimitsConfig(maxSearchLookthrough: 9));

        $this->subject->applyTo(
            $options,
            $this->limitsEntry(['freeDSxLimitSize' => ['25']]),
        );

        self::assertSame(
            (new SearchLimitsConfig())->getMaxSearchLookthrough(),
            $options->getSearchLimitsConfig()->getMaxSearchLookthrough(),
        );
    }

    /**
     * @param list<string> $values
     */
    #[DataProvider('refusedValueProvider')]
    public function test_a_value_the_cap_does_not_accept_is_refused_naming_the_attribute(array $values): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('freeDSxLimitTime');

        $this->subject->assertValid($this->limitsEntry(['freeDSxLimitTime' => $values]));
    }

    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function refusedValueProvider(): iterable
    {
        yield 'a negative number' => [['-1']];
        yield 'not a number' => [['ten']];
        yield 'a fraction' => [['1.5']];
        yield 'past the largest integer' => [['99999999999999999999']];
        yield 'two values' => [['1', '2']];
    }

    public function test_a_refused_value_is_left_out_of_the_message(): void
    {
        try {
            $this->subject->assertValid($this->limitsEntry(['freeDSxLimitSize' => ['-12345']]));
            self::fail('A negative cap should have been refused.');
        } catch (InvalidArgumentException $e) {
            self::assertStringNotContainsString(
                '12345',
                $e->getMessage(),
            );
        }
    }

    public function test_an_entry_holding_only_accepted_values_is_valid(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($this->limitsEntry([
            'freeDSxLimitSize' => ['0'],
            'freeDSxLimitPagingSessions' => ['10'],
        ]));
    }

    private function optionsWith(SearchLimitsConfig $limits): ServerOptions
    {
        return TestServerOptions::defaults()->setSearchLimitsConfig($limits);
    }

    /**
     * @param array<string, list<string>> $caps
     */
    private function limitsEntry(array $caps): Entry
    {
        return Entry::fromArray(
            ConfigDn::Limits->value,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxLimits'],
                'cn' => ['limits'],
                ...$caps,
            ],
        );
    }
}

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
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\LimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class LimitsSectionTest extends TestCase
{
    private LimitsSection $subject;

    protected function setUp(): void
    {
        $this->subject = new LimitsSection();
    }

    public function test_it_is_held_in_the_configuration_tree(): void
    {
        self::assertSame(
            ConfigDn::Limits->value,
            $this->subject->dn()->toString(),
        );
    }

    public function test_its_settings_are_every_limit_it_holds(): void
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
                'freeDSxLimitAttributeValues',
                'freeDSxLimitValueBytes',
                'freeDSxLimitEntryBytes',
            ],
            $this->subject->settings(),
        );
    }

    public function test_every_setting_the_seed_stores_is_one_of_its_settings(): void
    {
        $seed = $this->subject->seed($this->optionsWithEveryLimit());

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

    public function test_the_seed_holds_every_configured_limit(): void
    {
        $seed = $this->subject->seed($this->optionsWithEveryLimit());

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
                'freeDSxLimitAttributeValues' => ['16'],
                'freeDSxLimitValueBytes' => ['1024'],
                'freeDSxLimitEntryBytes' => ['65536'],
            ],
            array_diff_key(
                $seed->toArray(),
                array_flip(['objectClass', 'cn', 'entryUUID']),
            ),
        );
    }

    public function test_the_seed_leaves_out_a_link_cap_that_keeps_the_default_bound(): void
    {
        $seed = $this->subject->seed(TestServerOptions::defaults());

        self::assertFalse($seed->has('freeDSxLimitLinkedValues'));
    }

    public function test_the_seed_is_a_limits_entry_in_the_configuration_tree(): void
    {
        self::assertSame(
            ['top', 'freeDSxServerConfig', 'freeDSxLimits'],
            $this->subject->seed(TestServerOptions::defaults())->get('objectClass')?->getValues(),
        );
    }

    public function test_the_limits_are_read_back_from_the_entry_that_stores_them(): void
    {
        $settings = ServedSettings::ofOptions($this->optionsWithEveryLimit());

        self::assertEquals(
            $settings,
            $this->subject->storedOver(
                new ServedSettings(),
                $this->subject->entryOf($settings),
            ),
        );
    }

    public function test_a_cap_the_entry_does_not_hold_keeps_its_default(): void
    {
        $defaults = new SearchLimitSettings();
        $limits = $this->subject->searchLimitsOf($this->limitsEntry(['freeDSxLimitSize' => ['25']]));

        self::assertSame(
            [
                25,
                $defaults->getMaxSearchLookthrough(),
                null,
            ],
            [
                $limits->getMaxSearchSize(),
                $limits->getMaxSearchLookthrough(),
                $limits->getMaxLinkedValues(),
            ],
        );
    }

    public function test_a_link_cap_of_zero_is_read_as_no_limit_rather_than_the_default_bound(): void
    {
        self::assertSame(
            0,
            $this->subject
                ->searchLimitsOf($this->limitsEntry(['freeDSxLimitLinkedValues' => ['0']]))
                ->getMaxLinkedValues(),
        );
    }

    public function test_an_entry_limit_the_entry_does_not_hold_keeps_its_default(): void
    {
        self::assertEquals(
            new EntryLimitSettings(maxValueBytes: 2048),
            $this->subject->entryLimitsOf($this->limitsEntry(['freeDSxLimitValueBytes' => ['2048']])),
        );
    }

    public function test_an_entry_limit_of_zero_is_read_as_no_limit(): void
    {
        self::assertEquals(
            new EntryLimitSettings(
                maxAttributeValues: 0,
                maxValueBytes: 0,
                maxEntryBytes: 0,
            ),
            $this->subject->entryLimitsOf($this->limitsEntry([
                'freeDSxLimitAttributeValues' => ['0'],
                'freeDSxLimitValueBytes' => ['0'],
                'freeDSxLimitEntryBytes' => ['0'],
            ])),
        );
    }

    #[DataProvider('tooLowEntryLimitProvider')]
    public function test_an_entry_limit_below_the_lowest_it_may_be_is_refused_naming_the_attribute(
        string $attribute,
        int $limit,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($attribute);

        $this->subject->assertValid($this->limitsEntry([$attribute => [(string) $limit]]));
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function tooLowEntryLimitProvider(): iterable
    {
        yield 'the values of an attribute' => [
            'freeDSxLimitAttributeValues',
            EntryLimitSettings::MIN_ATTRIBUTE_VALUES - 1,
        ];
        yield 'the bytes of a value' => [
            'freeDSxLimitValueBytes',
            EntryLimitSettings::MIN_VALUE_BYTES - 1,
        ];
        yield 'the bytes of an entry' => [
            'freeDSxLimitEntryBytes',
            EntryLimitSettings::MIN_ENTRY_BYTES - 1,
        ];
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
            'freeDSxLimitAttributeValues' => ['16'],
        ]));
    }

    private function optionsWithEveryLimit(): ServerOptions
    {
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()
            ->setSearchLimits(new SearchLimitSettings(
                maxSearchSize: 1,
                maxSearchTimeLimit: 2,
                maxSearchPageSize: 3,
                maxSearchLookthrough: 4,
                maxSearchPagedLookthrough: 5,
                maxSearchVlvLookthrough: 6,
                maxPagingSessions: 7,
                maxLinkedValues: 8,
            ))
            ->setEntryLimits(new EntryLimitSettings(
                maxAttributeValues: 16,
                maxValueBytes: 1024,
                maxEntryBytes: 65_536,
            ));

        return $options;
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

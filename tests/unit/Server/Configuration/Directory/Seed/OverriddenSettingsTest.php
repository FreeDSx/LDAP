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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Seed;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\OverriddenSettings;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class OverriddenSettingsTest extends TestCase
{
    /**
     * @param array<string, string> $initial
     * @param array<string, string> $served
     * @param list<string> $expected
     */
    #[DataProvider('settingProvider')]
    public function test_only_a_setting_asked_for_and_served_with_another_value_is_overridden(
        array $initial,
        array $served,
        array $expected,
    ): void {
        self::assertSame(
            $expected,
            OverriddenSettings::between(
                Entry::fromArray(
                    ConfigDn::Limits->value,
                    $initial,
                ),
                Entry::fromArray(
                    ConfigDn::Limits->value,
                    ['size' => '1000'],
                ),
                Entry::fromArray(
                    ConfigDn::Limits->value,
                    $served,
                ),
            ),
        );
    }

    /**
     * @return iterable<string, array{array<string, string>, array<string, string>, list<string>}>
     */
    public static function settingProvider(): iterable
    {
        yield 'left as shipped, served with another value' => [
            ['size' => '1000'],
            ['size' => '5'],
            [],
        ];
        yield 'asked for, served as asked' => [
            ['size' => '5'],
            ['size' => '5'],
            [],
        ];
        yield 'asked for, served as shipped' => [
            ['size' => '5'],
            ['size' => '1000'],
            ['size'],
        ];
        yield 'asked for, served without a value' => [
            ['size' => '5'],
            [],
            ['size'],
        ];
        yield 'shipped without a value and asked for' => [
            [
                'size' => '1000',
                'links' => '50',
            ],
            ['size' => '1000'],
            ['links'],
        ];
        yield 'asked to have no value' => [
            [],
            ['size' => '1000'],
            ['size'],
        ];
        yield 'served with a value nothing asked for' => [
            ['size' => '1000'],
            [
                'size' => '1000',
                'links' => '50',
            ],
            [],
        ];
    }
}

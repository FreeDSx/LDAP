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

use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ReplicationSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SectionSeededEntry;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SectionSeededEntryTest extends TestCase
{
    private SectionSeededEntry $subject;

    protected function setUp(): void
    {
        $this->subject = new SectionSeededEntry(new PasswordSection());
    }

    public function test_an_entry_holding_the_configured_values_is_not_overridden(): void
    {
        $options = self::optionsWith(new PasswordSettings(maxPasswordValues: 3));

        self::assertSame(
            [],
            $this->subject->overridden(
                $this->subject->seed($options),
                $options,
            ),
        );
    }

    public function test_each_configured_setting_the_entry_holds_another_value_of_is_overridden(): void
    {
        self::assertSame(
            [
                'freeDSxPasswordAllowPreHashed',
                'freeDSxPasswordMaxValues',
            ],
            $this->subject->overridden(
                $this->subject->seed(TestServerOptions::defaults()),
                self::optionsWith(new PasswordSettings(
                    allowPreHashedPasswords: true,
                    maxPasswordValues: 3,
                )),
            ),
        );
    }

    public function test_a_value_spelled_another_way_is_not_an_override(): void
    {
        $options = self::optionsWith(new PasswordSettings(allowPreHashedPasswords: true));

        self::assertSame(
            [],
            $this->subject->overridden(
                $this->subject->seed($options)->set(
                    'freeDSxPasswordAllowPreHashed',
                    'true',
                ),
                $options,
            ),
        );
    }

    public function test_a_setting_the_entry_left_to_its_default_is_an_override_of_another_configured_value(): void
    {
        $options = self::optionsWith(new PasswordSettings(maxPasswordValues: 3));

        self::assertSame(
            ['freeDSxPasswordMaxValues'],
            $this->subject->overridden(
                $this->subject->seed($options)->reset('freeDSxPasswordMaxValues'),
                $options,
            ),
        );
    }

    #[DataProvider('changedReplicationSettingProvider')]
    public function test_a_setting_left_as_shipped_is_not_overridden_by_the_value_the_directory_holds(
        string $setting,
        string $changed,
        ServerOptions $options,
    ): void {
        $subject = new SectionSeededEntry(new ReplicationSection());

        self::assertSame(
            [],
            $subject->overridden(
                $subject->seed($options)->set(
                    $setting,
                    $changed,
                ),
                $options,
            ),
        );
    }

    /**
     * @return iterable<string, array{string, string, ServerOptions}>
     */
    public static function changedReplicationSettingProvider(): iterable
    {
        yield 'confidentiality on a standalone server' => [
            'freeDSxReplicationConfidentiality',
            'FALSE',
            TestServerOptions::defaults(),
        ];
        yield 'poll interval on a standalone server' => [
            'freeDSxReplicationPollInterval',
            '50',
            TestServerOptions::defaults(),
        ];
        yield 'forward interval on a standalone server' => [
            'freeDSxReplicationForwardInterval',
            '250',
            TestServerOptions::defaults(),
        ];
        yield 'retained records on a standalone server' => [
            'freeDSxReplicationRetentionRecords',
            '100',
            TestServerOptions::defaults(),
        ];
        yield 'retained age on a standalone server' => [
            'freeDSxReplicationRetentionAge',
            '3600',
            TestServerOptions::defaults(),
        ];
        yield 'forward interval on a provider' => [
            'freeDSxReplicationForwardInterval',
            '250',
            TestServerOptions::provider(),
        ];
    }

    private static function optionsWith(PasswordSettings $passwords): ServerOptions
    {
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()->setPasswords($passwords);

        return $options;
    }
}

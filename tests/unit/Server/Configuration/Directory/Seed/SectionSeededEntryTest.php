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

use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SectionSeededEntry;
use FreeDSx\Ldap\ServerOptions;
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
        $options = self::optionsWithMaxValues(3);

        self::assertFalse($this->subject->isOverridden(
            $this->subject->seed($options),
            $options,
        ));
    }

    public function test_an_entry_holding_another_value_is_overridden(): void
    {
        self::assertTrue($this->subject->isOverridden(
            $this->subject->seed(self::optionsWithMaxValues(2)),
            self::optionsWithMaxValues(3),
        ));
    }

    public function test_a_value_spelled_another_way_is_not_an_override(): void
    {
        $options = TestServerOptions::defaults();
        $options->getPasswordConfig()->setAllowPreHashedPasswords(true);

        self::assertFalse($this->subject->isOverridden(
            $this->subject->seed($options)->set(
                'freeDSxPasswordAllowPreHashed',
                'true',
            ),
            $options,
        ));
    }

    public function test_a_setting_the_entry_leaves_to_the_default_the_options_configure_is_not_an_override(): void
    {
        $options = TestServerOptions::defaults();

        self::assertFalse($this->subject->isOverridden(
            $this->subject->seed($options)->reset('freeDSxPasswordMaxValues'),
            $options,
        ));
    }

    public function test_a_setting_the_entry_left_to_its_default_is_an_override_of_another_configured_value(): void
    {
        $options = self::optionsWithMaxValues(3);

        self::assertTrue($this->subject->isOverridden(
            $this->subject->seed($options)->reset('freeDSxPasswordMaxValues'),
            $options,
        ));
    }

    /**
     * @param positive-int $maxValues
     */
    private static function optionsWithMaxValues(int $maxValues): ServerOptions
    {
        $options = TestServerOptions::defaults();
        $options->getPasswordConfig()->setMaxPasswordValues($maxValues);

        return $options;
    }
}

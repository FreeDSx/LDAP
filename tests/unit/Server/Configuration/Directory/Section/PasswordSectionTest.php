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
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class PasswordSectionTest extends TestCase
{
    private PasswordSection $subject;

    protected function setUp(): void
    {
        $this->subject = new PasswordSection();
    }

    public function test_it_is_held_in_the_configuration_tree(): void
    {
        self::assertSame(
            ConfigDn::Password->value,
            $this->subject->dn()->toString(),
        );
    }

    public function test_its_settings_are_every_attribute_it_holds(): void
    {
        self::assertSame(
            [
                'freeDSxPasswordAllowPreHashed',
                'freeDSxPasswordReportAccountLock',
                'freeDSxPasswordMaxValues',
                'freeDSxPasswordLastSuccessPrecision',
                'freeDSxPasswordDefaultPolicy',
            ],
            $this->subject->settings(),
        );
    }

    public function test_the_seed_names_the_default_policy_only_when_one_is_configured(): void
    {
        $options = TestServerOptions::defaults();
        $without = $this->subject->seed($options);

        $options->getInitialSettings()->setPasswordPolicy(PasswordPolicy::standard());

        self::assertSame(
            [null, [ConfigDn::DefaultPasswordPolicy->value]],
            [
                $without->get(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY)?->getValues(),
                $this->subject->seed($options)->get(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY)?->getValues(),
            ],
        );
    }

    public function test_the_default_policy_is_read_from_the_entry(): void
    {
        $default = 'cn=staff,' . ConfigDn::PasswordPolicies->value;

        self::assertSame(
            [$default, null],
            [
                PasswordSection::defaultPolicyOf($this->passwordEntry([
                    PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY => [$default],
                ]))?->toString(),
                PasswordSection::defaultPolicyOf($this->passwordEntry([])),
            ],
        );
    }

    public function test_every_setting_the_seed_stores_is_one_of_its_settings(): void
    {
        $seed = $this->subject->seed(TestServerOptions::defaults());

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

    public function test_the_seed_holds_every_configured_setting(): void
    {
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()->setPasswords(new PasswordSettings(
            allowPreHashedPasswords: true,
            reportAccountLock: true,
            maxPasswordValues: 3,
            lastSuccessPrecision: 300,
        ));

        self::assertSame(
            [
                'freeDSxPasswordAllowPreHashed' => ['TRUE'],
                'freeDSxPasswordReportAccountLock' => ['TRUE'],
                'freeDSxPasswordMaxValues' => ['3'],
                'freeDSxPasswordLastSuccessPrecision' => ['300'],
            ],
            array_diff_key(
                $this->subject->seed($options)->toArray(),
                array_flip(['objectClass', 'cn', 'entryUUID']),
            ),
        );
    }

    public function test_the_seed_is_a_password_entry_in_the_configuration_tree(): void
    {
        self::assertSame(
            ['top', 'freeDSxServerConfig', 'freeDSxPassword'],
            $this->subject->seed(TestServerOptions::defaults())->get('objectClass')?->getValues(),
        );
    }

    public function test_the_settings_are_read_back_from_the_entry_that_stores_them(): void
    {
        $settings = new ServedSettings(passwords: new PasswordSettings(
            allowPreHashedPasswords: true,
            reportAccountLock: true,
            maxPasswordValues: 3,
            lastSuccessPrecision: 300,
        ));

        self::assertEquals(
            $settings,
            $this->subject->storedOver(
                new ServedSettings(),
                $this->subject->entryOf($settings),
            ),
        );
    }

    public function test_the_settings_are_read_whatever_their_case(): void
    {
        self::assertEquals(
            new PasswordSettings(
                allowPreHashedPasswords: true,
                reportAccountLock: true,
                maxPasswordValues: 4,
                lastSuccessPrecision: 0,
            ),
            $this->subject->settingsOf($this->passwordEntry([
                'freeDSxPasswordAllowPreHashed' => ['true'],
                'freeDSxPasswordReportAccountLock' => ['True'],
                'freeDSxPasswordMaxValues' => ['4'],
                'freeDSxPasswordLastSuccessPrecision' => ['0'],
            ])),
        );
    }

    public function test_a_setting_the_entry_does_not_hold_takes_its_default(): void
    {
        self::assertEquals(
            new PasswordSettings(),
            $this->subject->settingsOf($this->passwordEntry([])),
        );
    }

    /**
     * @param array<string, list<string>> $settings
     */
    #[DataProvider('refusedValueProvider')]
    public function test_a_value_the_setting_does_not_accept_is_refused_naming_the_attribute(
        array $settings,
        string $attribute,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($attribute);

        $this->subject->assertValid($this->passwordEntry($settings));
    }

    /**
     * @return iterable<string, array{array<string, list<string>>, string}>
     */
    public static function refusedValueProvider(): iterable
    {
        yield 'a boolean that is not one' => [
            ['freeDSxPasswordAllowPreHashed' => ['yes']],
            'freeDSxPasswordAllowPreHashed',
        ];
        yield 'two booleans' => [
            ['freeDSxPasswordReportAccountLock' => ['TRUE', 'FALSE']],
            'freeDSxPasswordReportAccountLock',
        ];
        yield 'a default policy outside the shared policies' => [
            [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY => ['cn=policy,dc=foo,dc=bar']],
            PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY,
        ];
        yield 'a default policy naming the container' => [
            [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY => [ConfigDn::PasswordPolicies->value]],
            PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY,
        ];
        yield 'a maximum of zero' => [
            ['freeDSxPasswordMaxValues' => ['0']],
            'freeDSxPasswordMaxValues',
        ];
        yield 'a maximum that is not a number' => [
            ['freeDSxPasswordMaxValues' => ['many']],
            'freeDSxPasswordMaxValues',
        ];
        yield 'a negative precision' => [
            ['freeDSxPasswordLastSuccessPrecision' => ['-1']],
            'freeDSxPasswordLastSuccessPrecision',
        ];
        yield 'a precision that is not a number' => [
            ['freeDSxPasswordLastSuccessPrecision' => ['soon']],
            'freeDSxPasswordLastSuccessPrecision',
        ];
    }

    public function test_an_entry_holding_only_accepted_values_is_valid(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($this->passwordEntry([
            'freeDSxPasswordAllowPreHashed' => ['FALSE'],
            'freeDSxPasswordReportAccountLock' => ['TRUE'],
            'freeDSxPasswordMaxValues' => ['1'],
            'freeDSxPasswordLastSuccessPrecision' => ['0'],
        ]));
    }

    /**
     * @param array<string, list<string>> $settings
     */
    private function passwordEntry(array $settings): Entry
    {
        return Entry::fromArray(
            ConfigDn::Password->value,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxPassword'],
                'cn' => ['password'],
                ...$settings,
            ],
        );
    }
}

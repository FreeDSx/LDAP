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
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AuthSection;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class AuthSectionTest extends TestCase
{
    private AuthSection $subject;

    protected function setUp(): void
    {
        $this->subject = new AuthSection(new ListenerProtection(
            (new NetworkConfig())->setTransport('tcp'),
            true,
        ));
    }

    public function test_it_is_held_in_the_configuration_tree(): void
    {
        self::assertSame(
            ConfigDn::Auth->value,
            $this->subject->dn()->toString(),
        );
    }

    public function test_its_settings_are_every_attribute_it_holds(): void
    {
        self::assertSame(
            [
                'freeDSxAuthRequired',
                'freeDSxAuthAllowAnonymous',
                'freeDSxAuthConfidentiality',
            ],
            $this->subject->settings(),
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
        $seed = $this->subject->seed(TestServerOptions::defaults()
            ->setRequireAuthentication(false)
            ->setAllowAnonymous(true)
            ->setRequireConfidentiality(ConfidentialityRequirement::CredentialBind));

        self::assertSame(
            [
                'freeDSxAuthRequired' => ['FALSE'],
                'freeDSxAuthAllowAnonymous' => ['TRUE'],
                'freeDSxAuthConfidentiality' => ['credentialBind'],
            ],
            array_diff_key(
                $seed->toArray(),
                array_flip(['objectClass', 'cn', 'entryUUID']),
            ),
        );
    }

    public function test_the_seed_is_an_auth_entry_in_the_configuration_tree(): void
    {
        self::assertSame(
            ['top', 'freeDSxServerConfig', 'freeDSxAuth'],
            $this->subject->seed(TestServerOptions::defaults())->get('objectClass')?->getValues(),
        );
    }

    public function test_applying_an_entry_serves_its_settings_whatever_their_case(): void
    {
        $options = TestServerOptions::defaults();

        $this->subject->applyTo(
            $options,
            $this->authEntry([
                'freeDSxAuthRequired' => ['false'],
                'freeDSxAuthAllowAnonymous' => ['True'],
                'freeDSxAuthConfidentiality' => ['ALLOPERATIONS'],
            ]),
        );

        self::assertSame(
            [false, true, ConfidentialityRequirement::AllOperations],
            self::settingsOf($options),
        );
    }

    public function test_a_setting_the_entry_does_not_hold_takes_its_default_rather_than_the_configured_value(): void
    {
        $options = TestServerOptions::defaults()
            ->setRequireAuthentication(false)
            ->setAllowAnonymous(true)
            ->setRequireConfidentiality(ConfidentialityRequirement::AllOperations);

        $this->subject->applyTo(
            $options,
            $this->authEntry([]),
        );

        self::assertSame(
            [true, false, ConfidentialityRequirement::None],
            self::settingsOf($options),
        );
    }

    public function test_applying_an_entry_serves_a_requirement_the_listener_cannot_satisfy(): void
    {
        $options = TestServerOptions::defaults();

        $this->subject->applyTo(
            $options,
            $this->authEntry(['freeDSxAuthConfidentiality' => ['credentialBind']]),
        );

        self::assertSame(
            ConfidentialityRequirement::CredentialBind,
            $options->getRequireConfidentiality(),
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

        $this->subject->assertValid($this->authEntry($settings));
    }

    /**
     * @return iterable<string, array{array<string, list<string>>, string}>
     */
    public static function refusedValueProvider(): iterable
    {
        yield 'a boolean that is not one' => [
            ['freeDSxAuthRequired' => ['yes']],
            'freeDSxAuthRequired',
        ];
        yield 'two booleans' => [
            ['freeDSxAuthAllowAnonymous' => ['TRUE', 'FALSE']],
            'freeDSxAuthAllowAnonymous',
        ];
        yield 'an unknown requirement' => [
            ['freeDSxAuthConfidentiality' => ['tls']],
            'freeDSxAuthConfidentiality',
        ];
        yield 'two requirements' => [
            ['freeDSxAuthConfidentiality' => ['none', 'allOperations']],
            'freeDSxAuthConfidentiality',
        ];
    }

    public function test_a_refused_value_is_left_out_of_the_message(): void
    {
        try {
            $this->subject->assertValid($this->authEntry(['freeDSxAuthConfidentiality' => ['secret-word']]));
            self::fail('An unknown requirement should have been refused.');
        } catch (InvalidArgumentException $e) {
            self::assertStringNotContainsString(
                'secret-word',
                $e->getMessage(),
            );
        }
    }

    #[DataProvider('demandingRequirementProvider')]
    public function test_a_requirement_the_listener_cannot_satisfy_is_refused(string $requirement): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('freeDSxAuthConfidentiality');

        $this->subject->assertValid($this->authEntry(['freeDSxAuthConfidentiality' => [$requirement]]));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function demandingRequirementProvider(): iterable
    {
        yield 'credential binds' => ['credentialBind'];
        yield 'all operations' => ['allOperations'];
    }

    public function test_a_requirement_is_accepted_on_a_listener_that_can_protect_a_connection(): void
    {
        $this->expectNotToPerformAssertions();

        (new AuthSection(new ListenerProtection(
            (new NetworkConfig())->setUseSsl(true),
            true,
        )))->assertValid($this->authEntry([
            'freeDSxAuthConfidentiality' => ['allOperations'],
        ]));
    }

    public function test_an_entry_holding_only_accepted_values_is_valid_on_an_unprotected_listener(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($this->authEntry([
            'freeDSxAuthRequired' => ['TRUE'],
            'freeDSxAuthAllowAnonymous' => ['FALSE'],
            'freeDSxAuthConfidentiality' => ['none'],
        ]));
    }

    /**
     * @return array{bool, bool, ConfidentialityRequirement}
     */
    private static function settingsOf(ServerOptions $options): array
    {
        return [
            $options->isRequireAuthentication(),
            $options->isAllowAnonymous(),
            $options->getRequireConfidentiality(),
        ];
    }

    /**
     * @param array<string, list<string>> $settings
     */
    private function authEntry(array $settings): Entry
    {
        return Entry::fromArray(
            ConfigDn::Auth->value,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxAuth'],
                'cn' => ['auth'],
                ...$settings,
            ],
        );
    }
}

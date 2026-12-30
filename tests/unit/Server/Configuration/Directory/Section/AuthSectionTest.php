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
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\CertificateMapping;
use FreeDSx\Ldap\Server\Config\Stored\CertificateName;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AuthSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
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
                'freeDSxAuthSaslMechanism',
                'freeDSxAuthFingerprintRequired',
                'freeDSxAuthCertificateMapping',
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
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()->setAuth(new AuthSettings(
            requireAuthentication: false,
            allowAnonymous: true,
            requireConfidentiality: ConfidentialityRequirement::CredentialBind,
            saslMechanisms: [
                SaslMechanism::Plain,
                SaslMechanism::ScramSha256,
            ],
            requireCertificateFingerprint: false,
            certificateMapping: new CertificateMapping(
                CertificateName::Email,
                'mail',
            ),
        ));

        self::assertSame(
            [
                'freeDSxAuthRequired' => ['FALSE'],
                'freeDSxAuthAllowAnonymous' => ['TRUE'],
                'freeDSxAuthConfidentiality' => ['credentialBind'],
                'freeDSxAuthSaslMechanism' => ['PLAIN', 'SCRAM-SHA-256'],
                'freeDSxAuthFingerprintRequired' => ['FALSE'],
                'freeDSxAuthCertificateMapping' => ['email=mail'],
            ],
            array_diff_key(
                $this->subject->seed($options)->toArray(),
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

    public function test_the_settings_are_read_back_from_the_entry_that_stores_them(): void
    {
        $settings = new ServedSettings(auth: new AuthSettings(
            requireAuthentication: false,
            allowAnonymous: true,
            requireConfidentiality: ConfidentialityRequirement::CredentialBind,
            saslMechanisms: SaslMechanism::cases(),
            requireCertificateFingerprint: false,
            certificateMapping: new CertificateMapping(
                CertificateName::DnsName,
                'host',
            ),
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
            new AuthSettings(
                requireAuthentication: false,
                allowAnonymous: true,
                requireConfidentiality: ConfidentialityRequirement::AllOperations,
                saslMechanisms: [SaslMechanism::CramMd5],
                requireCertificateFingerprint: false,
                certificateMapping: new CertificateMapping(
                    CertificateName::UserPrincipalName,
                    'mail',
                ),
            ),
            $this->subject->settingsOf($this->authEntry([
                'freeDSxAuthRequired' => ['false'],
                'freeDSxAuthAllowAnonymous' => ['True'],
                'freeDSxAuthConfidentiality' => ['ALLOPERATIONS'],
                'freeDSxAuthSaslMechanism' => ['cram-md5'],
                'freeDSxAuthFingerprintRequired' => ['False'],
                'freeDSxAuthCertificateMapping' => ['userprincipalname=mail'],
            ])),
        );
    }

    public function test_only_the_sasl_mechanisms_have_no_default_when_the_entry_holds_no_setting(): void
    {
        self::assertEquals(
            new AuthSettings(saslMechanisms: []),
            $this->subject->settingsOf($this->authEntry([])),
        );
    }

    public function test_settings_allowing_no_sasl_mechanism_store_none(): void
    {
        self::assertNull($this->subject->entryOf(new ServedSettings(
            auth: new AuthSettings(saslMechanisms: []),
        ))->get('freeDSxAuthSaslMechanism'));
    }

    public function test_a_requirement_the_listener_cannot_satisfy_is_still_read(): void
    {
        self::assertSame(
            ConfidentialityRequirement::CredentialBind,
            $this->subject
                ->settingsOf($this->authEntry(['freeDSxAuthConfidentiality' => ['credentialBind']]))
                ->getRequireConfidentiality(),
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
        yield 'a SASL mechanism the server does not have' => [
            ['freeDSxAuthSaslMechanism' => ['PLAIN', 'DIGEST-MD5']],
            'freeDSxAuthSaslMechanism',
        ];
        yield 'a channel binding variant' => [
            ['freeDSxAuthSaslMechanism' => ['SCRAM-SHA-256-PLUS']],
            'freeDSxAuthSaslMechanism',
        ];
        yield 'a mapping from an unknown name' => [
            ['freeDSxAuthCertificateMapping' => ['serialNumber=mail']],
            'freeDSxAuthCertificateMapping',
        ];
        yield 'two mappings' => [
            ['freeDSxAuthCertificateMapping' => ['email=mail', 'commonName=cn']],
            'freeDSxAuthCertificateMapping',
        ];
        yield 'a mapping without an attribute' => [
            ['freeDSxAuthCertificateMapping' => ['email']],
            'an attribute',
        ];
    }

    public function test_a_mapping_to_an_attribute_the_schema_lacks_is_still_read(): void
    {
        self::assertSame(
            'notDefined',
            $this->subject
                ->settingsOf($this->authEntry(['freeDSxAuthCertificateMapping' => ['email=notDefined']]))
                ->getCertificateMapping()
                ?->getAttribute(),
        );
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

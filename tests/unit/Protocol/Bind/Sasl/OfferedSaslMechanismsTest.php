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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Bind\Sasl;

use FreeDSx\Ldap\Protocol\Bind\Sasl\OfferedSaslMechanisms;
use FreeDSx\Ldap\Server\Config\ClientCertificates;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class OfferedSaslMechanismsTest extends TestCase
{
    private AuthSettings $settings;

    protected function setUp(): void
    {
        $this->settings = new AuthSettings(saslMechanisms: [
            SaslMechanism::External,
            SaslMechanism::Plain,
        ]);
    }

    #[TestWith([ClientCertificates::Optional])]
    #[TestWith([ClientCertificates::Required])]
    public function test_external_is_offered_where_client_certificates_are_verified(
        ClientCertificates $clientCertificates,
    ): void {
        $subject = OfferedSaslMechanisms::of(
            $this->settings,
            (new NetworkConfig())->setClientCertificates($clientCertificates),
        );

        self::assertSame(
            ['EXTERNAL', 'PLAIN'],
            $subject->names(),
        );
    }

    public function test_external_is_not_offered_where_client_certificates_are_not_verified(): void
    {
        $subject = OfferedSaslMechanisms::of(
            $this->settings,
            new NetworkConfig(),
        );

        self::assertSame(
            [
                ['PLAIN'],
                false,
            ],
            [
                $subject->names(),
                $subject->has('EXTERNAL'),
            ],
        );
    }

    public function test_the_default_settings_offer_nothing_until_client_certificates_are_verified(): void
    {
        self::assertTrue(OfferedSaslMechanisms::of(
            new AuthSettings(),
            new NetworkConfig(),
        )->isEmpty());
    }

    #[DataProvider('namesNotOfferedProvider')]
    public function test_a_name_outside_the_list_is_not_offered(string $name): void
    {
        self::assertFalse((new OfferedSaslMechanisms([SaslMechanism::Plain]))->has($name));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function namesNotOfferedProvider(): iterable
    {
        yield 'a mechanism that is not allowed' => ['CRAM-MD5'];
        yield 'a mechanism the server does not have' => ['GSSAPI'];
        yield 'a channel binding variant' => ['SCRAM-SHA-256-PLUS'];
    }
}

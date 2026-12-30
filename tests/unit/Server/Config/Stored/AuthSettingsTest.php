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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use PHPUnit\Framework\TestCase;

final class AuthSettingsTest extends TestCase
{
    public function test_authentication_is_required_by_default_with_no_demand_on_the_connection(): void
    {
        $subject = new AuthSettings();

        self::assertSame(
            [
                true,
                false,
                ConfidentialityRequirement::None,
            ],
            [
                $subject->isRequireAuthentication(),
                $subject->isAllowAnonymous(),
                $subject->getRequireConfidentiality(),
            ],
        );
    }

    public function test_external_is_the_only_sasl_mechanism_allowed_by_default(): void
    {
        self::assertSame(
            [SaslMechanism::External],
            (new AuthSettings())->getSaslMechanisms(),
        );
    }

    public function test_a_certificate_needs_its_fingerprint_on_the_entry_by_default(): void
    {
        self::assertTrue((new AuthSettings())->isRequireCertificateFingerprint());
    }

    public function test_the_same_sasl_mechanisms_are_held_alike_however_they_are_given(): void
    {
        self::assertEquals(
            new AuthSettings(saslMechanisms: [
                SaslMechanism::Plain,
                SaslMechanism::ScramSha256,
            ]),
            new AuthSettings(saslMechanisms: [
                SaslMechanism::ScramSha256,
                SaslMechanism::Plain,
                SaslMechanism::ScramSha256,
            ]),
        );
    }
}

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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Initialization\Advisory\CleartextBindAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use PHPUnit\Framework\TestCase;

final class CleartextBindAdvisoryTest extends TestCase
{
    public function test_it_warns_when_a_plaintext_listener_accepts_credential_binds(): void
    {
        self::assertEquals(
            [InitializationWarning::cleartextBindsAllowed()],
            self::advisory(
                ConfidentialityRequirement::None,
                (new NetworkConfig())->setTransport('tcp'),
            )->warnings(),
        );
    }

    public function test_it_does_not_warn_when_confidentiality_is_required(): void
    {
        self::assertSame(
            [],
            self::advisory(
                ConfidentialityRequirement::CredentialBind,
                (new NetworkConfig())->setTransport('tcp'),
            )->warnings(),
        );
    }

    public function test_it_does_not_warn_on_a_unix_socket(): void
    {
        self::assertSame(
            [],
            self::advisory(
                ConfidentialityRequirement::None,
                (new NetworkConfig())->setTransport('unix'),
            )->warnings(),
        );
    }

    public function test_it_does_not_warn_for_an_ldaps_listener(): void
    {
        self::assertSame(
            [],
            self::advisory(
                ConfidentialityRequirement::None,
                (new NetworkConfig())->setUseSsl(true),
            )->warnings(),
        );
    }

    private static function advisory(
        ConfidentialityRequirement $requirement,
        NetworkConfig $network,
    ): CleartextBindAdvisory {
        return new CleartextBindAdvisory(
            $requirement,
            new ListenerProtection(
                $network,
                true,
            ),
        );
    }
}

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

use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Initialization\Advisory\UnsatisfiableReplicationConfidentialityAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConfigRefusesCredentialsReason;
use PHPUnit\Framework\TestCase;

final class UnsatisfiableReplicationConfidentialityAdvisoryTest extends TestCase
{
    public function test_it_warns_when_replication_needs_a_protection_no_listener_offers(): void
    {
        self::assertEquals(
            [
                InitializationWarning::refusesCredentials(
                    ConfigRefusesCredentialsReason::ReplicationConfidentialityUnsatisfiable,
                ),
            ],
            self::advisory(
                true,
                (new NetworkConfig())->setTransport('tcp'),
            )->warnings(),
        );
    }

    public function test_it_does_not_warn_when_replication_needs_no_protection(): void
    {
        self::assertSame(
            [],
            self::advisory(
                false,
                (new NetworkConfig())->setTransport('tcp'),
            )->warnings(),
        );
    }

    public function test_it_does_not_warn_when_starttls_can_protect_a_connection(): void
    {
        self::assertSame(
            [],
            self::advisory(
                true,
                (new NetworkConfig())->setSslCert('/etc/ldap/server.pem'),
            )->warnings(),
        );
    }

    private static function advisory(
        bool $required,
        NetworkConfig $network,
    ): UnsatisfiableReplicationConfidentialityAdvisory {
        return new UnsatisfiableReplicationConfidentialityAdvisory(
            $required,
            new ListenerProtection(
                $network,
                true,
            ),
        );
    }
}

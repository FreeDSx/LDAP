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
use FreeDSx\Ldap\Server\Initialization\Advisory\UnsatisfiableConfidentialityAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConfigRefusesCredentialsReason;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class UnsatisfiableConfidentialityAdvisoryTest extends TestCase
{
    #[DataProvider('demandingRequirementProvider')]
    public function test_it_warns_when_no_connection_can_satisfy_the_requirement(
        ConfidentialityRequirement $requirement,
    ): void {
        self::assertEquals(
            [InitializationWarning::refusesCredentials(ConfigRefusesCredentialsReason::ConfidentialityUnsatisfiable)],
            self::advisory(
                $requirement,
                (new NetworkConfig())->setTransport('tcp'),
            )->warnings(),
        );
    }

    /**
     * @return iterable<string, array{ConfidentialityRequirement}>
     */
    public static function demandingRequirementProvider(): iterable
    {
        yield 'credential binds' => [ConfidentialityRequirement::CredentialBind];
        yield 'all operations' => [ConfidentialityRequirement::AllOperations];
    }

    public function test_it_does_not_warn_when_nothing_is_required(): void
    {
        self::assertSame(
            [],
            self::advisory(
                ConfidentialityRequirement::None,
                (new NetworkConfig())->setTransport('tcp'),
            )->warnings(),
        );
    }

    public function test_it_does_not_warn_when_starttls_can_protect_a_connection(): void
    {
        self::assertSame(
            [],
            self::advisory(
                ConfidentialityRequirement::CredentialBind,
                (new NetworkConfig())->setSslCert('/etc/ldap/server.pem'),
            )->warnings(),
        );
    }

    private static function advisory(
        ConfidentialityRequirement $requirement,
        NetworkConfig $network,
    ): UnsatisfiableConfidentialityAdvisory {
        return new UnsatisfiableConfidentialityAdvisory(
            $requirement,
            new ListenerProtection(
                $network,
                true,
            ),
        );
    }
}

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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\UpstreamProtection;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaUpstreamConfidentialityRequirement;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ReplicaUpstreamConfidentialityRequirementTest extends TestCase
{
    public function test_a_primary_that_cannot_be_encrypted_is_refused_when_confidentiality_is_required(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The primary connection is not encrypted.');

        self::requirementFor(new ConsumerConfig(
            primary: new ClientOptions(),
            requireUpstreamConfidentiality: true,
        ))->assertMet();
    }

    public function test_a_primary_using_start_tls_is_met_when_confidentiality_is_required(): void
    {
        $this->expectNotToPerformAssertions();

        self::requirementFor(new ConsumerConfig(
            primary: new ClientOptions(),
            useStartTls: true,
            requireUpstreamConfidentiality: true,
        ))->assertMet();
    }

    #[DataProvider('protectedPrimaryProvider')]
    public function test_a_protected_primary_is_met_when_confidentiality_is_required(ClientOptions $primary): void
    {
        $this->expectNotToPerformAssertions();

        self::requirementFor(new ConsumerConfig(
            primary: $primary,
            requireUpstreamConfidentiality: true,
        ))->assertMet();
    }

    /**
     * @return iterable<string, array{ClientOptions}>
     */
    public static function protectedPrimaryProvider(): iterable
    {
        yield 'LDAPS' => [(new ClientOptions())->setUseSsl(true)];
        yield 'LDAPS with a self-signed certificate pinned by its CA' => [(new ClientOptions())
            ->setUseSsl(true)
            ->setSslCaCert('/etc/freedsx/provider-ca.pem')];
        yield 'a unix socket' => [(new ClientOptions())
            ->setTransport('unix')
            ->setServers(['/var/run/ldap.sock'])];
    }

    #[DataProvider('unverifiedPrimaryProvider')]
    public function test_a_primary_whose_certificate_is_not_verified_is_refused_when_confidentiality_is_required(
        ClientOptions $primary,
    ): void {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The primary certificate is not verified.');

        self::requirementFor(new ConsumerConfig(
            primary: $primary,
            requireUpstreamConfidentiality: true,
        ))->assertMet();
    }

    /**
     * @return iterable<string, array{ClientOptions}>
     */
    public static function unverifiedPrimaryProvider(): iterable
    {
        yield 'validation off' => [(new ClientOptions())
            ->setUseSsl(true)
            ->setSslValidateCert(false)];
        yield 'self-signed allowed' => [(new ClientOptions())
            ->setUseSsl(true)
            ->setSslAllowSelfSigned(true)];
    }

    public function test_an_unverified_primary_is_met_when_confidentiality_is_not_required(): void
    {
        $this->expectNotToPerformAssertions();

        self::requirementFor(new ConsumerConfig(
            primary: (new ClientOptions())->setSslValidateCert(false),
            requireUpstreamConfidentiality: false,
        ))->assertMet();
    }

    public function test_a_primary_that_cannot_be_encrypted_is_met_when_confidentiality_is_not_required(): void
    {
        $this->expectNotToPerformAssertions();

        self::requirementFor(new ConsumerConfig(
            primary: new ClientOptions(),
            requireUpstreamConfidentiality: false,
        ))->assertMet();
    }

    private static function requirementFor(ConsumerConfig $config): ReplicaUpstreamConfidentialityRequirement
    {
        return new ReplicaUpstreamConfidentialityRequirement(
            $config,
            new UpstreamProtection($config),
        );
    }
}

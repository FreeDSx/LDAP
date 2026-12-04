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
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaUpstreamConfidentialityRequirement;
use PHPUnit\Framework\TestCase;

final class ReplicaUpstreamConfidentialityRequirementTest extends TestCase
{
    public function test_a_primary_that_cannot_be_encrypted_is_refused_when_confidentiality_is_required(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The primary connection is not encrypted.');

        (new ReplicaUpstreamConfidentialityRequirement(new ConsumerConfig(
            primary: new ClientOptions(),
            requireUpstreamConfidentiality: true,
        )))->assertMet();
    }

    public function test_a_primary_using_start_tls_is_met_when_confidentiality_is_required(): void
    {
        $this->expectNotToPerformAssertions();

        (new ReplicaUpstreamConfidentialityRequirement(new ConsumerConfig(
            primary: new ClientOptions(),
            useStartTls: true,
            requireUpstreamConfidentiality: true,
        )))->assertMet();
    }

    public function test_a_primary_using_ldaps_is_met_when_confidentiality_is_required(): void
    {
        $this->expectNotToPerformAssertions();

        (new ReplicaUpstreamConfidentialityRequirement(new ConsumerConfig(
            primary: (new ClientOptions())->setUseSsl(true),
            requireUpstreamConfidentiality: true,
        )))->assertMet();
    }

    public function test_a_primary_that_cannot_be_encrypted_is_met_when_confidentiality_is_not_required(): void
    {
        $this->expectNotToPerformAssertions();

        (new ReplicaUpstreamConfidentialityRequirement(new ConsumerConfig(
            primary: new ClientOptions(),
            requireUpstreamConfidentiality: false,
        )))->assertMet();
    }
}

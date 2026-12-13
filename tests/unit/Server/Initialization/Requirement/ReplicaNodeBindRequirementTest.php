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
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaNodeBindRequirement;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ReplicaNodeBindRequirementTest extends TestCase
{
    #[DataProvider('acceptedBindProvider')]
    public function test_a_replica_binding_as_its_own_node_starts(BindRequest $bind): void
    {
        $this->expectNotToPerformAssertions();

        $this->requirementFor($bind)->assertMet();
    }

    /**
     * @return iterable<string, array{BindRequest}>
     */
    public static function acceptedBindProvider(): iterable
    {
        yield 'its own node' => [Operations::bind(
            'cn=edge1,' . ConfigDn::Nodes->value,
            'secret',
        )];
        yield 'its own node in another case and spelling' => [Operations::bind(
            'commonName=EDGE1,' . ConfigDn::Nodes->value,
            'secret',
        )];
        yield 'a SASL bind the primary maps to a node' => [Operations::bindSasl(mechanism: MechanismName::EXTERNAL)];
    }

    #[DataProvider('refusedBindProvider')]
    public function test_a_replica_not_binding_as_its_own_node_is_refused(BindRequest $bind): void
    {
        $this->expectException(RuntimeException::class);

        $this->requirementFor($bind)->assertMet();
    }

    /**
     * @return iterable<string, array{BindRequest}>
     */
    public static function refusedBindProvider(): iterable
    {
        yield 'another node' => [Operations::bind(
            'cn=edge2,' . ConfigDn::Nodes->value,
            'secret',
        )];
        yield 'an ordinary entry' => [Operations::bind(
            'cn=user,dc=foo,dc=bar',
            'secret',
        )];
        yield 'a name that is no DN' => [Operations::bind(
            'user',
            'secret',
        )];
        yield 'its own node without a password' => [Operations::bind(
            'cn=edge1,' . ConfigDn::Nodes->value,
            '',
        )];
        yield 'an anonymous bind' => [Operations::bindAnonymously()];
        yield 'an anonymous SASL bind' => [Operations::bindSasl(mechanism: MechanismName::ANONYMOUS)];
    }

    public function test_a_replica_without_a_bind_is_refused(): void
    {
        $this->expectException(RuntimeException::class);

        $this->requirementFor(null)->assertMet();
    }

    private function requirementFor(?BindRequest $bind): ReplicaNodeBindRequirement
    {
        $consumer = new ConsumerConfig(new ClientOptions());

        if ($bind !== null) {
            $consumer->setBind($bind);
        }

        return new ReplicaNodeBindRequirement(
            ReplicationConfig::forReplica(
                new NodeId('edge1'),
                $consumer,
            ),
            new AttributeTypeSpelling(SchemaResource::Core->load()),
        );
    }
}

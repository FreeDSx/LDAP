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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\Replication\ProviderConfig;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use PHPUnit\Framework\TestCase;

final class ReplicationConfigTest extends TestCase
{
    public function test_a_role_without_a_node_id_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ReplicationConfig(provider: new ProviderConfig());
    }

    public function test_a_server_that_would_be_both_a_provider_and_a_replica_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ReplicationConfig(
            new NodeId('dc1'),
            new ProviderConfig(),
            new ConsumerConfig(new ClientOptions()),
        );
    }

    public function test_the_origin_is_the_node_id_in_lower_case(): void
    {
        self::assertSame(
            'dc1',
            (string) ReplicationConfig::forProvider(new NodeId('DC1'))->getOrigin(),
        );
    }

    public function test_the_origin_of_a_server_with_no_role_is_local(): void
    {
        self::assertSame(
            'local',
            (string) (new ReplicationConfig())->getOrigin(),
        );
    }
}

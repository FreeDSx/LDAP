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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Sync\Consumer\PrimaryConnectionFactory;
use PHPUnit\Framework\TestCase;

final class PrimaryConnectionFactoryTest extends TestCase
{
    public function test_the_address_names_each_server_with_its_port(): void
    {
        $subject = new PrimaryConnectionFactory(new ConsumerConfig((new ClientOptions())
            ->setServers([
                'primary-a.example.com',
                'primary-b.example.com',
            ])
            ->setPort(636)));

        self::assertSame(
            'primary-a.example.com:636, primary-b.example.com:636',
            $subject->address(),
        );
    }

    public function test_only_the_factory_for_the_shared_configuration_syncs_it(): void
    {
        $config = new ConsumerConfig(new ClientOptions());

        self::assertSame(
            [
                true,
                false,
            ],
            [
                PrimaryConnectionFactory::forSharedConfiguration($config)->syncsSharedConfiguration(),
                (new PrimaryConnectionFactory($config))->syncsSharedConfiguration(),
            ],
        );
    }

    public function test_the_address_of_a_unix_socket_is_its_path(): void
    {
        $subject = new PrimaryConnectionFactory(new ConsumerConfig((new ClientOptions())
            ->setServers(['/var/run/ldap.sock'])
            ->setTransport('unix')));

        self::assertSame(
            '/var/run/ldap.sock',
            $subject->address(),
        );
    }
}

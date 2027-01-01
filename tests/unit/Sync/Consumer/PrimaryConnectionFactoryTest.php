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

use DateTimeImmutable;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Control\Sync\SyncSchemaControl;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\PrimaryBinder;
use FreeDSx\Ldap\Sync\Consumer\PrimaryConnectionFactory;
use FreeDSx\Ldap\Sync\Consumer\Schema\DataSyncSchema;
use FreeDSx\Socket\Io\Waiter\StreamWaiterInterface;
use PHPUnit\Framework\TestCase;

final class PrimaryConnectionFactoryTest extends TestCase
{
    public function test_the_address_names_each_server_with_its_port(): void
    {
        self::assertSame(
            'primary-a.example.com:636, primary-b.example.com:636',
            PrimaryConnectionFactory::addressOf((new ClientOptions())
                ->setServers([
                    'primary-a.example.com',
                    'primary-b.example.com',
                ])
                ->setPort(636)),
        );
    }

    public function test_only_the_factory_for_the_shared_configuration_syncs_it(): void
    {
        $config = new ConsumerConfig(new ClientOptions());
        $binder = $this->createMock(PrimaryBinder::class);

        self::assertSame(
            [
                true,
                false,
            ],
            [
                PrimaryConnectionFactory::forSharedConfiguration(
                    $config,
                    $binder,
                    null,
                )->syncsSharedConfiguration(),
                (new PrimaryConnectionFactory(
                    $config,
                    $binder,
                    null,
                ))->syncsSharedConfiguration(),
            ],
        );
    }

    public function test_the_data_sync_names_the_schema_it_adopts(): void
    {
        $adopted = new ResolvedSchema(
            new Schema(),
            new DateTimeImmutable('2027-01-01T10:00:00Z'),
            fingerprint: 'adopted',
        );
        $schema = $this->createMock(DataSyncSchema::class);
        $schema
            ->expects(self::once())
            ->method('adopt')
            ->willReturn($adopted);
        $subject = new PrimaryConnectionFactory(
            new ConsumerConfig(new ClientOptions()),
            $this->createStub(PrimaryBinder::class),
            null,
            schema: $schema,
        );

        $sync = $subject->connectSyncRepl($subject->makeClient());

        $subject->nameSchema($sync);

        self::assertSame(
            'adopted',
            $sync->controls()
                ->getByClass(SyncSchemaControl::class)
                ?->getFingerprint(),
        );
    }

    public function test_a_read_timeout_of_its_own_leaves_the_configured_one_alone(): void
    {
        $config = new ConsumerConfig((new ClientOptions())->setTimeoutRead(60));

        (new PrimaryConnectionFactory(
            $config,
            $this->createMock(PrimaryBinder::class),
            null,
        ))->withReadTimeout(10);

        self::assertSame(
            60,
            $config->getPrimary()->getTimeoutRead(),
        );
    }

    public function test_a_client_waits_the_way_its_runner_does_without_a_change_to_the_configured_options(): void
    {
        $ofRunner = $this->createStub(StreamWaiterInterface::class);
        $configured = $this->createStub(StreamWaiterInterface::class);
        $config = new ConsumerConfig((new ClientOptions())->setStreamWaiter($configured));
        $client = (new PrimaryConnectionFactory(
            $config,
            $this->createMock(PrimaryBinder::class),
            $ofRunner,
        ))->makeClient();

        self::assertSame(
            [
                $ofRunner,
                $configured,
            ],
            [
                $client->getOptions()->getStreamWaiter(),
                $config->getPrimary()->getStreamWaiter(),
            ],
        );
    }

    public function test_the_address_of_a_unix_socket_is_its_path(): void
    {
        self::assertSame(
            '/var/run/ldap.sock',
            PrimaryConnectionFactory::addressOf((new ClientOptions())
                ->setServers(['/var/run/ldap.sock'])
                ->setTransport('unix')),
        );
    }
}

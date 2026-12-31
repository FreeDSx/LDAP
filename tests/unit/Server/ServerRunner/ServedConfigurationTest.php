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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner;

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\ServerRunner\ServedConfiguration;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ServedConfigurationTest extends TestCase
{
    private ServerOptions $options;

    private RecordingLogger $logger;

    private ServedConfiguration $subject;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::defaults();
        $this->logger = new RecordingLogger();
        $this->subject = new ServedConfiguration(
            $this->options,
            $this->createMock(ServerProtocolFactoryInterface::class),
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
        );
    }

    public function test_it_runs_the_callback_set_for_a_ready_server(): void
    {
        $runs = 0;
        $this->options->setOnServerReady(static function () use (&$runs): void {
            $runs++;
        });

        $this->subject->notifyReady();

        self::assertSame(
            1,
            $runs,
        );
    }

    public function test_its_limits_come_from_the_network_configuration(): void
    {
        $this->options
            ->getNetworkConfig()
            ->setMaxConnections(7)
            ->setSocketAcceptTimeout(0.25)
            ->setShutdownTimeout(9);

        self::assertSame(
            [7, 0.25, 9.0],
            [
                $this->subject->maxConnections(),
                $this->subject->acceptTimeout(),
                $this->subject->shutdownTimeout(),
            ],
        );
    }

    public function test_the_limit_of_the_process_is_what_it_can_serve_whatever_the_server_allows(): void
    {
        $this->options
            ->getNetworkConfig()
            ->setMaxConnections(5_000);
        $subject = new ServedConfiguration(
            $this->options,
            $this->createMock(ServerProtocolFactoryInterface::class),
            new EventLogger($this->logger),
            new ConnectionCeiling(
                1_024,
                processes: 4,
            ),
        );

        self::assertSame(
            [5_000, 960],
            [$subject->maxConnections(), $subject->maxConnectionsOfProcess()],
        );
    }

    public function test_it_records_an_event_with_its_context_and_cause(): void
    {
        $this->subject->record(
            ServerEvent::ClientError,
            ['conn_id' => 5],
            new RuntimeException('The client failed.'),
        );

        self::assertSame(
            [ServerEvent::ClientError->value],
            $this->logger->events(),
        );
        self::assertSame(
            [5, RuntimeException::class],
            [
                $this->logger->records[0]['context']['conn_id'] ?? null,
                $this->logger->records[0]['context'][EventContext::EXCEPTION_CLASS] ?? null,
            ],
        );
    }
}

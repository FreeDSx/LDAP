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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber;

use FreeDSx\Ldap\Server\Configuration\ConfigReloaderInterface;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerTransition;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ServerConfigurationTest extends TestCase
{
    private ConfigReloaderInterface&MockObject $reloader;

    private MetricsRecorderInterface&MockObject $metricsRecorder;

    private ServerConfiguration $subject;

    protected function setUp(): void
    {
        $this->reloader = $this->createMock(ConfigReloaderInterface::class);
        $this->metricsRecorder = $this->createMock(MetricsRecorderInterface::class);
        $protocolFactory = $this->createMock(ServerProtocolFactoryInterface::class);
        $this->subject = new ServerConfiguration(
            new RunnerConfiguration(
                $this->optionsAllowing(100),
                $protocolFactory,
                static fn(): ServerProtocolFactoryInterface => $protocolFactory,
            ),
            new ConnectionCeiling(
                1_024,
                3,
            ),
            $this->metricsRecorder,
        );
    }

    public function test_a_reload_serves_its_connection_limit_up_to_what_the_process_can_wait_on(): void
    {
        $this->reloader
            ->method('reload')
            ->willReturn($this->optionsAllowing(5_000));
        $this->metricsRecorder
            ->expects(self::once())
            ->method('record')
            ->with(self::callback(
                static fn(ServerObservation $observed): bool => $observed->transition === ServerTransition::Reloaded,
            ));
        $before = $this->subject->served()->maxConnections();

        self::assertSame(
            [100, true, 320],
            [$before, $this->subject->reload(), $this->subject->served()->maxConnections()],
        );
    }

    public function test_a_failed_reload_keeps_what_is_served_and_counts_as_none(): void
    {
        $this->reloader
            ->method('reload')
            ->willThrowException(new RuntimeException('The configuration is invalid.'));
        $this->metricsRecorder
            ->expects(self::never())
            ->method('record');

        self::assertSame(
            [false, 100],
            [$this->subject->reload(), $this->subject->served()->maxConnections()],
        );
    }

    private function optionsAllowing(int $maxConnections): ServerOptions
    {
        $options = TestServerOptions::defaults()->setConfigReloader($this->reloader);
        $options->getNetworkConfig()->setMaxConnections($maxConnections);

        return $options;
    }
}

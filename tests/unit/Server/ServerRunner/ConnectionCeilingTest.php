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

use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ConnectionCeilingTest extends TestCase
{
    /**
     * @return array<string, array{ConnectionCeiling, int, int}>
     */
    public static function ceilingProvider(): array
    {
        return [
            'nothing limits the process' => [new ConnectionCeiling(), 5_000, 5_000],
            'neither limit is set' => [new ConnectionCeiling(), 0, 0],
            'a connection limit above what the process can wait on' => [new ConnectionCeiling(1_024), 5_000, 960],
            'a connection limit below what the process can wait on' => [new ConnectionCeiling(1_024), 100, 100],
            'no connection limit' => [new ConnectionCeiling(1_024), 0, 960],
            'too few descriptors for even one client' => [new ConnectionCeiling(32), 100, 1],
            'only sockets counted' => [
                new ConnectionCeiling(
                    256,
                    ConnectionCeiling::SPARE_SOCKETS,
                ),
                1_000,
                250,
            ],
            'two descriptors for each client' => [
                new ConnectionCeiling(
                    1_025,
                    ConnectionCeiling::SPARE_DESCRIPTORS,
                    2,
                ),
                5_000,
                480,
            ],
            'several processes' => [self::ofFourProcesses(1_024), 5_000, 3_840],
            'a connection limit that only several processes can reach' => [self::ofFourProcesses(1_024), 1_024, 1_024],
        ];
    }

    #[DataProvider('ceilingProvider')]
    public function test_a_connection_limit_is_lowered_to_the_clients_the_server_can_wait_on(
        ConnectionCeiling $subject,
        int $maxConnections,
        int $expected,
    ): void {
        self::assertSame(
            [$expected, $expected !== $maxConnections],
            [$subject->applyTo($maxConnections), $subject->isReachedBefore($maxConnections)],
        );
    }

    /**
     * @return array<string, array{ConnectionCeiling, int, int}>
     */
    public static function shareProvider(): array
    {
        return [
            'one process' => [new ConnectionCeiling(1_024), 100, 100],
            'an even share' => [self::ofFourProcesses(null), 1_024, 256],
            'an uneven share' => [self::ofFourProcesses(null), 1_025, 257],
            'more than the processes can wait on' => [self::ofFourProcesses(1_024), 5_000, 960],
            'no limit' => [self::ofFourProcesses(null), 0, 0],
        ];
    }

    #[DataProvider('shareProvider')]
    public function test_processes_share_the_clients_evenly(
        ConnectionCeiling $subject,
        int $maxConnections,
        int $expected,
    ): void {
        self::assertSame(
            $expected,
            $subject->shareOf($maxConnections),
        );
    }

    private static function ofFourProcesses(?int $watchableStreams): ConnectionCeiling
    {
        return new ConnectionCeiling(
            $watchableStreams,
            processes: 4,
        );
    }
}

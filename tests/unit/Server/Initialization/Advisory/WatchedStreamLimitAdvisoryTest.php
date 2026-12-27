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

use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Initialization\Advisory\WatchedStreamLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class WatchedStreamLimitAdvisoryTest extends TestCase
{
    /**
     * @return array<string, array{int}>
     */
    public static function unreachableLimitProvider(): array
    {
        return [
            'more clients than the process can wait on' => [1_024],
            'no connection limit' => [0],
        ];
    }

    #[DataProvider('unreachableLimitProvider')]
    public function test_it_warns_of_the_clients_served_instead(int $maxConnections): void
    {
        self::assertEquals(
            [
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::WatchedStreamLimit,
                    [
                        'watched_stream_limit' => 1_024,
                        'max_connections' => 320,
                    ],
                ),
            ],
            $this->advisoryFor($maxConnections)->warnings(),
        );
    }

    public function test_it_does_not_warn_when_every_client_allowed_can_be_waited_on(): void
    {
        self::assertSame(
            [],
            $this->advisoryFor(320)->warnings(),
        );
    }

    public function test_it_does_not_warn_without_a_limit_on_what_a_process_can_wait_on(): void
    {
        self::assertSame(
            [],
            (new WatchedStreamLimitAdvisory(
                (new NetworkConfig())->setMaxConnections(0),
                new ConnectionCeiling(),
            ))->warnings(),
        );
    }

    private function advisoryFor(int $maxConnections): WatchedStreamLimitAdvisory
    {
        return new WatchedStreamLimitAdvisory(
            (new NetworkConfig())->setMaxConnections($maxConnections),
            new ConnectionCeiling(
                1_024,
                3,
            ),
        );
    }
}

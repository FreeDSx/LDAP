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

namespace Tests\Unit\FreeDSx\Ldap\Server\Metrics\Rollup;

use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDeltaMessage;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDeltaMessageFactory;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use PHPUnit\Framework\TestCase;

use function json_decode;
use function json_encode;

use const JSON_THROW_ON_ERROR;

final class MetricsDeltaMessageTest extends TestCase
{
    public function test_it_round_trips_a_delta_through_the_wire_form(): void
    {
        $delta = new MetricsDelta(
            [
                'op.n.search' => 4,
                'rc.0' => 4,
                'traffic.sent' => 4096,
            ],
            [
                new ReplicaMetrics(
                    ReplicaState::Retrying,
                    1_000,
                    2_000,
                    3,
                ),
                new ReplicaMetrics(
                    ReplicaState::Persisting,
                    4_000,
                    session: ReplicaSession::Shared,
                ),
            ],
        );

        $rebuilt = $this->overTheWire($delta);

        self::assertSame(
            $delta->counters,
            $rebuilt->counters,
        );
        self::assertEquals(
            $delta->replicas,
            $rebuilt->replicas,
        );
    }

    public function test_a_delta_with_no_counters_or_replica_survives_the_wire_form(): void
    {
        $rebuilt = $this->overTheWire(new MetricsDelta());

        self::assertSame(
            [
                [],
                [],
            ],
            [
                $rebuilt->counters,
                $rebuilt->replicas,
            ],
        );
    }

    public function test_a_replica_state_naming_no_known_state_is_dropped_from_the_wire_form(): void
    {
        $rebuilt = (new MetricsDeltaMessageFactory())->fromArray([
            'counters' => [],
            'replicas' => [
                ['state' => 'syncing'],
                'persisting',
                ['state' => 'persisting'],
            ],
        ]);

        self::assertInstanceOf(
            MetricsDeltaMessage::class,
            $rebuilt,
        );
        self::assertEquals(
            [new ReplicaMetrics(ReplicaState::Persisting)],
            $rebuilt->delta()->replicas,
        );
    }

    private function overTheWire(MetricsDelta $delta): MetricsDelta
    {
        $decoded = json_decode(
            json_encode(
                (new MetricsDeltaMessage($delta))->toArray(),
                JSON_THROW_ON_ERROR,
            ),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );
        self::assertIsArray($decoded);

        $message = (new MetricsDeltaMessageFactory())->fromArray($decoded);
        self::assertInstanceOf(
            MetricsDeltaMessage::class,
            $message,
        );

        return $message->delta();
    }
}

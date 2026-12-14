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

namespace FreeDSx\Ldap\Server\Metrics\Rollup;

use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\SnapshotValue;
use FreeDSx\Ldap\Server\System\Process\Channel\ChannelMessage;
use FreeDSx\Ldap\Server\System\Process\Channel\ChannelMessageFactory;

use function is_array;

/**
 * Rebuilds a MetricsDeltaMessage from its wire form on the parent's end of a ChildChannel.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class MetricsDeltaMessageFactory implements ChannelMessageFactory
{
    /**
     * @param array<array-key, mixed> $data
     */
    public function fromArray(array $data): ChannelMessage
    {
        return new MetricsDeltaMessage(new MetricsDelta(
            SnapshotValue::toIntMap($data['counters'] ?? null),
            self::replicas($data['replicas'] ?? null),
        ));
    }

    /**
     * Drops an entry naming no known state.
     *
     * @return list<ReplicaMetrics>
     */
    private static function replicas(mixed $data): array
    {
        if (!is_array($data)) {
            return [];
        }

        $replicas = [];

        foreach ($data as $entry) {
            $replica = is_array($entry)
                ? ReplicaMetrics::fromArray($entry)
                : null;

            if ($replica !== null) {
                $replicas[] = $replica;
            }
        }

        return $replicas;
    }
}

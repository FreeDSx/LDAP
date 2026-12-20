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
use FreeDSx\Ldap\Server\System\Process\Channel\ChannelMessageFactory;
use FreeDSx\Ldap\Server\System\Process\Channel\ChildChannel;
use WeakMap;

use function array_map;
use function array_values;
use function max;
use function microtime;
use function min;

/**
 * Moves a child's metrics to the parent over a ChildChannel.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class MetricsRollupCoordinator implements MetricsFlushInterface
{
    /**
     * Batch sends by op count and elapsed time to keep the frame rate low.
     */
    private const FLUSH_OPS = 256;

    private const FLUSH_INTERVAL_SECONDS = 0.1;

    /**
     * How long an exiting child waits for a stalled parent to take its last frames.
     */
    private const FINISH_TIMEOUT_SECONDS = 1.0;

    private ?ChildChannel $boundChannel = null;

    private int $opsSinceSend = 0;

    private float $lastSendAt = 0.0;

    /**
     * In the parent: the last state of each sync each child reported, keyed by its session.
     *
     * @var WeakMap<ChildChannel, array<string, ReplicaMetrics>>
     */
    private WeakMap $replicaStates;

    public function __construct(
        private readonly StoredMetricsDeltas $deltas,
        private readonly ChannelMessageFactory $messageFactory = new MetricsDeltaMessageFactory(),
    ) {
        $this->replicaStates = new WeakMap();
    }

    public function openChannel(): ChildChannel
    {
        return ChildChannel::create($this->messageFactory);
    }

    /**
     * In the child: clear metrics inherited from the parent and bind the channel this child reports on.
     */
    public function enterChild(ChildChannel $channel): void
    {
        $this->deltas->reset();
        $this->boundChannel = $channel;
        $this->opsSinceSend = 0;
        $this->lastSendAt = microtime(true);
    }

    /**
     * In the child: report accumulated metrics once the batch reaches its op count or time bound.
     */
    public function flush(): void
    {
        $this->opsSinceSend++;

        if ($this->batchIsReady()) {
            $this->sendDelta();
        }
    }

    /**
     * In the child: report what has accumulated now, for a process with no operations to fill a batch.
     */
    public function flushNow(): void
    {
        $this->sendDelta();
    }

    /**
     * In the child: the seconds left in the batch's interval while operations wait to be sent, or null when none do.
     */
    public function dueIn(): ?float
    {
        if ($this->boundChannel === null || $this->opsSinceSend === 0) {
            return null;
        }

        return min(
            self::FLUSH_INTERVAL_SECONDS,
            max(
                0.0,
                self::FLUSH_INTERVAL_SECONDS - (microtime(true) - $this->lastSendAt),
            ),
        );
    }

    /**
     * In the child: send the final accumulated delta, then close the write end so the parent reads EOF.
     */
    public function finish(): void
    {
        if ($this->boundChannel === null) {
            return;
        }

        $this->boundChannel->send(new MetricsDeltaMessage($this->deltas->take()));
        $this->boundChannel->drain(self::FINISH_TIMEOUT_SECONDS);
        $this->boundChannel->closeWrite();
    }

    /**
     * In the parent: fold any metrics deltas available on a child's channel into the totals.
     */
    public function collect(ChildChannel $channel): void
    {
        foreach ($channel->receive() as $message) {
            if (!$message instanceof MetricsDeltaMessage) {
                continue;
            }

            $delta = $message->delta();
            $this->deltas->merge($delta);
            $this->keepReplicaStates(
                $channel,
                $delta,
            );
        }
    }

    /**
     * In the parent once the child has exited: fold in its last report, and show each sync it left running as stopped.
     */
    public function release(ChildChannel $channel): void
    {
        $this->collect($channel);
        $replicas = $this->replicaStates[$channel] ?? [];
        unset($this->replicaStates[$channel]);

        if ($replicas === []) {
            return;
        }

        $this->deltas->merge(new MetricsDelta(replicas: array_map(
            static fn(ReplicaMetrics $replica): ReplicaMetrics => $replica->stopped(),
            array_values($replicas),
        )));
    }

    private function keepReplicaStates(
        ChildChannel $channel,
        MetricsDelta $delta,
    ): void {
        $states = $this->replicaStates[$channel] ?? [];

        foreach ($delta->replicas as $replica) {
            $states[$replica->session->value] = $replica;
        }

        if ($states !== []) {
            $this->replicaStates[$channel] = $states;
        }
    }

    /**
     * Whether the accumulated batch has reached its op-count or time bound and should be sent.
     */
    private function batchIsReady(): bool
    {
        return $this->opsSinceSend >= self::FLUSH_OPS
            || (microtime(true) - $this->lastSendAt) >= self::FLUSH_INTERVAL_SECONDS;
    }

    private function sendDelta(): void
    {
        if ($this->boundChannel === null || !$this->boundChannel->flush()) {
            return;
        }

        $this->boundChannel->send(new MetricsDeltaMessage($this->deltas->take()));
        $this->opsSinceSend = 0;
        $this->lastSendAt = microtime(true);
    }
}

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

namespace FreeDSx\Ldap\Server\System\Process\Child;

use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\System\Process\Channel\ChildChannel;

/**
 * How one forked child reports its metrics to the parent.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ChildReporter
{
    public function __construct(
        private ChildChannel $channel,
        private MetricsRollupCoordinator $metricsRollup,
    ) {}

    /**
     * In the parent after the fork: keep only the end it reads.
     */
    public function inParent(): void
    {
        $this->channel->parentKeepRead();
    }

    /**
     * In the child after the fork: keep only the end it writes, and report nothing it inherited from the parent.
     */
    public function inChild(): void
    {
        $this->channel->childKeepWrite();
        $this->metricsRollup->enterChild($this->channel);
    }

    /**
     * In the child before it exits: send what is left.
     */
    public function finish(): void
    {
        $this->metricsRollup->finish();
    }

    /**
     * In the parent: fold in what the child has reported so far.
     */
    public function collect(): void
    {
        $this->metricsRollup->collect($this->channel);
    }

    /**
     * In the parent once the child has exited: fold in its last report, then close the channel.
     */
    public function release(): void
    {
        $this->metricsRollup->release($this->channel);
        $this->channel->close();
    }

    /**
     * When the fork failed and no child will report, or in a child holding the parent's copy.
     */
    public function close(): void
    {
        $this->channel->close();
    }
}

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

namespace Tests\Support\FreeDSx\Ldap\Server\System\Process\Child;

use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDeltaMessage;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\System\Process\Channel\ChildChannel;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporterFactoryInterface;

/**
 * Opens real reporters whose child side has already sent one scripted delta, so no child needs to run.
 */
final class ScriptedChildReporters implements ChildReporterFactoryInterface
{
    /**
     * @var list<ChildChannel>
     */
    private array $channels = [];

    public function __construct(
        private readonly MetricsRollupCoordinator $rollup,
        private readonly MetricsDelta $delta,
    ) {}

    public function openChildReporter(): ChildReporter
    {
        $channel = $this->rollup->openChannel();
        $channel->send(new MetricsDeltaMessage($this->delta));
        $this->channels[] = $channel;

        return new ChildReporter(
            $channel,
            $this->rollup,
        );
    }

    /**
     * Whether every reporter opened is closed, so none can still yield its scripted delta.
     */
    public function areAllClosed(): bool
    {
        foreach ($this->channels as $channel) {
            if ($channel->receive() !== []) {
                return false;
            }
        }

        return $this->channels !== [];
    }
}

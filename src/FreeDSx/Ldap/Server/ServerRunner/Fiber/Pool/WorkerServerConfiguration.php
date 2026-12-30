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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool;

use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerTransition;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerConfigurationInterface;
use FreeDSx\Ldap\Server\ServerRunner\ServedConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerConfiguration;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;

/**
 * The configuration of a worker that follows the reloads its pool asks for.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerServerConfiguration implements ServerConfigurationInterface
{
    /**
     * @var array{worker_id: int}
     */
    private array $context = ['worker_id' => 0];

    public function __construct(
        private readonly WorkerConfiguration $configuration,
        private readonly ConnectionCeiling $ceiling,
        private readonly MetricsRecorderInterface $metricsRecorder,
        private readonly ClockInterface $clock,
    ) {}

    /**
     * Loads the configuration that the server was reloaded to before this worker started.
     *
     * @return bool whether the worker has the configuration the others serve
     */
    public function adoptOnStart(int $workerId): bool
    {
        $this->context = ['worker_id' => $workerId];
        $this->configuration->adoptOnStart($this->context);

        return $this->configuration->isCurrent();
    }

    public function served(): ServedConfiguration
    {
        return new ServedConfiguration(
            $this->configuration->options(),
            $this->configuration->protocolFactory(),
            $this->events(),
            $this->ceiling,
        );
    }

    public function reload(): bool
    {
        if (!$this->configuration->catchUp($this->context)) {
            return false;
        }

        $this->metricsRecorder->record(new ServerObservation(
            ServerTransition::Reloaded,
            $this->clock->now()->getTimestamp(),
        ));

        return true;
    }

    public function isBehind(): bool
    {
        return $this->configuration->isBehind();
    }

    public function events(): EventLogger
    {
        return $this->configuration
            ->events()
            ->withContext($this->context);
    }
}

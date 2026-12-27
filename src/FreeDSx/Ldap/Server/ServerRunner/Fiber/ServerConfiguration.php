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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber;

use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerTransition;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\ServedConfiguration;

use function time;

/**
 * What a process serving every client is configured with, kept within the number of clients it can wait on.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerConfiguration
{
    public function __construct(
        private readonly RunnerConfiguration $configuration,
        private readonly ConnectionCeiling $ceiling,
        private readonly MetricsRecorderInterface $metricsRecorder,
    ) {}

    public function served(): ServedConfiguration
    {
        return new ServedConfiguration(
            $this->configuration->options(),
            $this->configuration->protocolFactory(),
            $this->configuration->events(),
            $this->ceiling,
        );
    }

    /**
     * A failure keeps the configuration.
     *
     * @return bool whether a new configuration was adopted
     */
    public function reload(): bool
    {
        if (!$this->configuration->reload([])) {
            return false;
        }

        $this->metricsRecorder->record(new ServerObservation(
            ServerTransition::Reloaded,
            time(),
        ));

        return true;
    }

    /**
     * Replaced by a reload along with the rest.
     */
    public function events(): EventLogger
    {
        return $this->configuration->events();
    }
}

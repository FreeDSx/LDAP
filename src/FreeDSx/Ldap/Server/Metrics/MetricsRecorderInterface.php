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

namespace FreeDSx\Ldap\Server\Metrics;

use FreeDSx\Ldap\Server\Metrics\Observation\MetricObservationInterface;

/**
 * Sink that server components push metric observations to.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface MetricsRecorderInterface
{
    /**
     * Records one observation, ignoring any kind the recorder does not track.
     */
    public function record(MetricObservationInterface $observation): void;
}

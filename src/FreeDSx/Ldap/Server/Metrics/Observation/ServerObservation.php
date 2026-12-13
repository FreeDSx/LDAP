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

namespace FreeDSx\Ldap\Server\Metrics\Observation;

/**
 * The server starting or reloading its configuration.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ServerObservation implements MetricObservationInterface
{
    /**
     * @param int $at When it happened (Unix timestamp).
     */
    public function __construct(
        public ServerTransition $transition,
        public int $at,
    ) {}
}

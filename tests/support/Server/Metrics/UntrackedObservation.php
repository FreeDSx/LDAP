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

namespace Tests\Support\FreeDSx\Ldap\Server\Metrics;

use FreeDSx\Ldap\Server\Metrics\Observation\MetricObservationInterface;

/**
 * An observation of a kind no built-in recorder tracks, as one added later would be.
 */
final readonly class UntrackedObservation implements MetricObservationInterface {}

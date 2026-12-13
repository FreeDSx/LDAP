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

use FreeDSx\Ldap\Operation\OperationType;

/**
 * An operation entering its handler, which its completion later clears from the in-flight count.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class OperationStartedObservation implements MetricObservationInterface
{
    public function __construct(public OperationType $operation) {}
}

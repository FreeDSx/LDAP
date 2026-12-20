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

/**
 * Sends what a process has recorded to where the metrics are published, without waiting for a batch to fill.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface MetricsFlushInterface
{
    public function flushNow(): void;

    /**
     * The seconds until the metrics waiting to be sent are due, or null when none are waiting.
     */
    public function dueIn(): ?float;
}

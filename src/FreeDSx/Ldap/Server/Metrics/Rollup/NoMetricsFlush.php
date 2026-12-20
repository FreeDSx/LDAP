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
 * For a process whose metrics are recorded where they are published, or are not published at all.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class NoMetricsFlush implements MetricsFlushInterface
{
    public function flushNow(): void {}

    public function dueIn(): ?float
    {
        return null;
    }
}

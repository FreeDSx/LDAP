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

/**
 * Opens the channel a forked child reports its metrics to the parent on.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ChildReporterFactoryInterface
{
    /**
     * Null when nothing collects a child's metrics, or its channel cannot be made.
     */
    public function openChildReporter(): ?ChildReporter;
}

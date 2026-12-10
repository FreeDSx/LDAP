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
 * Opens no reporter, for a server that collects nothing from its children.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class NoChildReporters implements ChildReporterFactoryInterface
{
    public function openChildReporter(): ?ChildReporter
    {
        return null;
    }
}

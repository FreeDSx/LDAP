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

namespace FreeDSx\Ldap\Server\Logging;

/**
 * Why a server process could not adopt the configuration the server reloaded to.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ReloadNotAdoptedReason: string
{
    /**
     * The process started after the reload and could not load the reloaded configuration.
     */
    case Restarted = 'restarted';

    /**
     * Another process applied a reload this one failed.
     */
    case AppliedElsewhere = 'applied_elsewhere';
}

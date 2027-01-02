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

namespace FreeDSx\Ldap\Server\ServerRunner\Runtime\Process;

use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;

/**
 * How the processes of a running server reach each other under its runner.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ProcessRuntimeInterface
{
    /**
     * Asks the process that handles a reload signal for a reload.
     */
    public function reloadRequester(): ReloadRequesterInterface;

    public function metricsStore(): MetricsStoreInterface;
}

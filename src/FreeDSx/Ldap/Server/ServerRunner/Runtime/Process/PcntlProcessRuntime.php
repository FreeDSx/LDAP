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
use FreeDSx\Ldap\Server\Metrics\Store\ArrayMetricsStore;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;
use FreeDSx\Ldap\Server\ServerRunner\Pcntl\OwnerReloadRequester;

/**
 * Suits a process per client that signals the one that forked it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PcntlProcessRuntime implements ProcessRuntimeInterface
{
    private ?OwnerReloadRequester $reloadRequester = null;

    /**
     * Must be asked for first in the process that owns the server, before it forks.
     */
    public function reloadRequester(): ReloadRequesterInterface
    {
        return $this->reloadRequester ??= new OwnerReloadRequester();
    }

    public function metricsStore(): MetricsStoreInterface
    {
        return new ArrayMetricsStore();
    }
}

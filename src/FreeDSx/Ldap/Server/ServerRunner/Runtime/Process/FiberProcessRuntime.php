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
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ReloadRequester;

/**
 * Suits a single process that serves every client.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class FiberProcessRuntime implements ProcessRuntimeInterface
{
    public function __construct(private ReloadRequester $reloadRequester) {}

    public function reloadRequester(): ReloadRequesterInterface
    {
        return $this->reloadRequester;
    }

    public function metricsStore(): MetricsStoreInterface
    {
        return new ArrayMetricsStore();
    }
}

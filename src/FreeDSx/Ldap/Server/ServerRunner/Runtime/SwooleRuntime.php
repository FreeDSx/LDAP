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

namespace FreeDSx\Ldap\Server\ServerRunner\Runtime;

use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\Initialization\Requirement\RunnerExtensionsRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\SwooleClientCertificatesRequirement;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\CoroutineStartupTaskRunner;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;
use FreeDSx\Ldap\Server\Metrics\Store\SwooleTableMetricsStore;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\SwooleProcessControl;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\WorkerReloadRequester;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\CoroutineSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\CoroutineStoppableSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * Suits a coroutine per client that must yield to the others while it waits.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SwooleRuntime implements RuntimeInterface
{
    public function sleeper(): SleeperInterface
    {
        return new CoroutineSleeper();
    }

    public function stoppableSleeper(): StoppableSleeperInterface
    {
        return new CoroutineStoppableSleeper();
    }

    /**
     * Runs in a coroutine since storage can be reached only from one.
     */
    public function startupTaskRunner(): StartupTaskRunnerInterface
    {
        return new CoroutineStartupTaskRunner();
    }

    public function reloadRequester(): ReloadRequesterInterface
    {
        return new WorkerReloadRequester(new SwooleProcessControl());
    }

    /**
     * The table every worker shares must exist before the pool forks.
     */
    public function metricsStore(): MetricsStoreInterface
    {
        return new SwooleTableMetricsStore();
    }

    public function requirements(ServerListenerOptionsInterface $options): array
    {
        return [
            new RunnerExtensionsRequirement(
                ['swoole'],
                'The Swoole extension is required to use the Swoole runner.',
            ),
            new SwooleClientCertificatesRequirement($options),
        ];
    }
}

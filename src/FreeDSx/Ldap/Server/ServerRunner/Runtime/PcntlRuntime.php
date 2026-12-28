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
use FreeDSx\Ldap\Server\Initialization\TaskRunner\BlockingStartupTaskRunner;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use FreeDSx\Ldap\Server\Metrics\Store\ArrayMetricsStore;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;
use FreeDSx\Ldap\Server\ServerRunner\Pcntl\OwnerReloadRequester;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingStoppableSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

use function posix_getpid;

/**
 * Suits a process per client that may block while it waits.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PcntlRuntime implements RuntimeInterface
{
    private ?OwnerReloadRequester $reloadRequester = null;

    public function sleeper(): SleeperInterface
    {
        return new BlockingSleeper();
    }

    public function stoppableSleeper(): StoppableSleeperInterface
    {
        return new BlockingStoppableSleeper();
    }

    public function startupTaskRunner(): StartupTaskRunnerInterface
    {
        return new BlockingStartupTaskRunner();
    }

    /**
     * Must be asked for first in the process that owns the server, before it forks.
     */
    public function reloadRequester(): ReloadRequesterInterface
    {
        return $this->reloadRequester ??= new OwnerReloadRequester(posix_getpid());
    }

    public function metricsStore(): MetricsStoreInterface
    {
        return new ArrayMetricsStore();
    }

    public function requirements(ServerListenerOptionsInterface $options): array
    {
        return [
            new RunnerExtensionsRequirement(
                ['pcntl', 'posix'],
                'The pcntl and posix extensions are required to fork and manage child processes. '
                . 'Use the Fiber runner on Windows.',
            ),
        ];
    }
}

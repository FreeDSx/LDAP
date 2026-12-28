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

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\Initialization\Requirement\FiberRoleRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\RunnerExtensionsRequirement;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\BlockingStartupTaskRunner;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use FreeDSx\Ldap\Server\Metrics\Store\ArrayMetricsStore;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ReloadRequester;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\EventLoopSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\EventLoopStoppableSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * Suits one process with a fiber per client that lets the others run while it waits.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class FiberRuntime implements RuntimeInterface
{
    public function __construct(
        private readonly EventLoop $loop,
        private readonly EventLoopTaskSpawner $tasks,
        private readonly ReloadRequester $reloadRequester,
        private readonly PhpRuntime $php,
    ) {}

    public function sleeper(): SleeperInterface
    {
        return new EventLoopSleeper(
            $this->loop,
            $this->tasks,
        );
    }

    public function stoppableSleeper(): StoppableSleeperInterface
    {
        return new EventLoopStoppableSleeper($this->loop);
    }

    public function startupTaskRunner(): StartupTaskRunnerInterface
    {
        return new BlockingStartupTaskRunner();
    }

    public function reloadRequester(): ReloadRequesterInterface
    {
        return $this->reloadRequester;
    }

    public function metricsStore(): MetricsStoreInterface
    {
        return new ArrayMetricsStore();
    }

    public function requirements(ServerListenerOptionsInterface $options): array
    {
        $requirements = [new FiberRoleRequirement($options)];

        if ($this->php->isWindows()) {
            $requirements[] = new RunnerExtensionsRequirement(
                ['sockets'],
                'The Fiber runner needs the sockets extension on Windows. Add "extension=sockets" to your php.ini.',
            );
        }

        return $requirements;
    }
}

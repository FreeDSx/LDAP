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

namespace FreeDSx\Ldap\Container\Provider;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\Contributor\ListenerContributorInterface;
use FreeDSx\Ldap\Container\Contributor\ProxyListenerContributor;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequestSize;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\Initialization\NoDirectoryPreparation;
use FreeDSx\Ldap\Server\Initialization\Requirement\UpstreamConfidentialityRequirement;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\LongLivedTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\PcntlBackgroundTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\PeriodicTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\TaskProcesses;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\SwooleBackgroundTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\ServerProtocolFactory;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;

/**
 * Registers the forwarding-proxy services.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ProxyServerContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            ServerProtocolFactoryInterface::class => $this->makeProtocolFactory(...),
            BackgroundTasksInterface::class => $this->makeBackgroundTasks(...),
            ListenerContributorInterface::class => $this->makeListenerContributor(...),
            DirectoryPreparationInterface::class => static fn(): DirectoryPreparationInterface
                => new NoDirectoryPreparation(),
            CriticalControlValidator::class => static fn(): CriticalControlValidator => new CriticalControlValidator(),
            HeldRequestSize::class => static fn(): HeldRequestSize => new HeldRequestSize(preparesValues: false),
            AuthSettings::class => $this->makeAuthSettings(...),
        ];
    }

    /**
     * A proxy performs simple and anonymous binds only; SASL is never advertised.
     */
    private function makeAuthSettings(Container $container): AuthSettings
    {
        $options = $container->get(ProxyServerOptions::class);

        return new AuthSettings(
            $options->isRequireAuthentication(),
            $options->isAllowAnonymous(),
            $options->getRequireConfidentiality(),
            saslMechanisms: [],
        );
    }

    private function makeListenerContributor(Container $container): ListenerContributorInterface
    {
        return new ProxyListenerContributor(new ConfigurationChecks(
            requirements: [new UpstreamConfidentialityRequirement($container->get(ProxyOptions::class))],
        ));
    }

    private function makeProtocolFactory(Container $container): ServerProtocolFactoryInterface
    {
        return new ServerProtocolFactory($container);
    }

    private function makeBackgroundTasks(Container $container): BackgroundTasksInterface
    {
        $options = $container->get(ProxyServerOptions::class);
        $lifecycle = $container->get(TaskLifecycle::class);
        $restartPolicy = $container->get(RestartPolicy::class);

        if ($options->isRunnerMode(RunnerMode::Swoole)) {
            return new SwooleBackgroundTasks(
                [],
                [],
                $restartPolicy,
                $lifecycle,
            );
        }

        $processes = $container->get(TaskProcesses::class);

        return new PcntlBackgroundTasks(
            $processes,
            new PeriodicTaskRunner(
                $processes,
                [],
                $lifecycle,
            ),
            new LongLivedTaskRunner(
                $processes,
                [],
                $restartPolicy,
                $lifecycle,
            ),
        );
    }
}

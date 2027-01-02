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
use FreeDSx\Ldap\Container\CarriedServices;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequestSize;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Backend\NonResettable;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\NoDirectorySettings;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use FreeDSx\Ldap\Server\Configuration\NoFollowedConfiguration;
use FreeDSx\Ldap\Server\Configuration\ReloadCoordinator;
use FreeDSx\Ldap\Server\Configuration\Setup\PackedOptions;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\Initialization\NoDirectoryPreparation;
use FreeDSx\Ldap\Server\Initialization\Requirement\UnchangedOptionsRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\UpstreamConfidentialityRequirement;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;
use FreeDSx\Ldap\Server\ServerProtocolFactory;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\ProcessTraits;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;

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
            // Each client holds its socket and an upstream connection of its own.
            ProcessTraits::class => static fn(Container $c): ProcessTraits => new ProcessTraits(
                supportsMultipleWorkers: true,
                descriptorsPerClient: 2,
                socketsPerClient: 2,
                ownObjects: $c->get(PhpRuntime::class)->isWindows()
                    ? $c->get(PackedOptions::class)->ownObjects
                    : [],
            ),
            PackedOptions::class => static fn(Container $c): PackedOptions
                => $c->get(ProxyOptions::class)->getPackedOptions(),
            // The listener adds its own checks to these.
            ConfigurationChecks::class => $this->makeConfigurationChecks(...),
            ResettableInterface::class => static fn(): ResettableInterface => new NonResettable(),
            CarriedServices::class => static fn(): CarriedServices => new CarriedServices(),
            FollowedConfigurationInterface::class => static fn(): FollowedConfigurationInterface
                => new NoFollowedConfiguration(),
            DirectorySettingsInterface::class => static fn(): DirectorySettingsInterface => new NoDirectorySettings(),
            ReloadCoordinator::class => static fn(): ReloadCoordinator => new ReloadCoordinator(),
            DirectoryPreparationInterface::class => static fn(): DirectoryPreparationInterface
                => new NoDirectoryPreparation(),
            CriticalControlValidator::class => static fn(): CriticalControlValidator => new CriticalControlValidator(),
            HeldRequestSize::class => static fn(): HeldRequestSize => new HeldRequestSize(preparesValues: false),
            AuthSettings::class => $this->makeAuthSettings(...),
            WorkerLimits::class => static fn(): WorkerLimits => new WorkerLimits(),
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

    private function makeConfigurationChecks(Container $container): ConfigurationChecks
    {
        $options = $container->get(ProxyOptions::class);

        return new ConfigurationChecks(
            requirements: [new UpstreamConfidentialityRequirement($options)],
            startupRequirements: [
                new UnchangedOptionsRequirement(
                    $options,
                    $container->get(WorkerLimit::class),
                    $container->get(PhpRuntime::class),
                ),
            ],
        );
    }

    private function makeProtocolFactory(Container $container): ServerProtocolFactoryInterface
    {
        return new ServerProtocolFactory($container);
    }
}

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

namespace FreeDSx\Ldap\Container\Contributor;

use FreeDSx\Ldap\Server\AccessControl\Policy\AccessControlReloader;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\ServerOptions;

/**
 * A directory server's contribution: whatever it holds open is dropped per fork and carried across a reload.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class DirectoryListenerContributor implements ListenerContributorInterface
{
    /**
     * @param ResettableInterface $resettable Dropped per fork, so no child keeps a connection opened before it.
     * @param array<class-string, object> $reloadInstances
     * @param ServedSettings $settings The stored settings served along with the options.
     */
    public function __construct(
        private ResettableInterface $resettable,
        private array $reloadInstances,
        private ServerOptions $options,
        private ServedSettings $settings,
        private AccessControlReloader $accessControlReloader,
        private ConfigurationChecks $checks,
        private DirectorySettingsInterface $directorySettings,
        private WorkerLimits $queryWorkers,
    ) {}

    public function forkResettable(): ResettableInterface
    {
        return $this->resettable;
    }

    public function supportsMultipleWorkers(): bool
    {
        return $this->storageConfig()->isMultiProcessSafe();
    }

    public function descriptorsPerClient(): int
    {
        // A query worker holds the connection to the database instead of this process.
        return $this->queryWorkers->takeEveryRead()
            ? 1
            : 1 + $this->storageConfig()->descriptorsPerConnection();
    }

    public function reloadInstances(): array
    {
        return $this->reloadInstances;
    }

    public function adopt(): void
    {
        if ($this->settings->adoption?->isAdopted(ConfigDn::Access->dn()) === false) {
            $this->accessControlReloader->refuse($this->options);

            return;
        }

        $this->accessControlReloader->install(
            $this->options,
            $this->settings->access,
        );
    }

    public function followed(): FollowedConfigurationInterface
    {
        return $this->accessControlReloader;
    }

    public function directorySettings(): DirectorySettingsInterface
    {
        return $this->directorySettings;
    }

    public function checks(): ConfigurationChecks
    {
        return $this->checks;
    }

    private function storageConfig(): StorageConfigInterface
    {
        return $this->options->getDatabaseConfig()->getStorageConfig();
    }
}

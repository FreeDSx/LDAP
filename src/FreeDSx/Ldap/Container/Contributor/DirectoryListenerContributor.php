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

use FreeDSx\Ldap\Server\AccessControl\AccessControlReloader;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Initialization\StartupChecks;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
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
     */
    public function __construct(
        private ResettableInterface $resettable,
        private array $reloadInstances,
        private StorageConfigInterface $storageConfig,
        private AccessControlReloader $accessControlReloader,
        private StartupChecks $checks,
        private DirectorySettingsInterface $directorySettings,
    ) {}

    public function forkResettable(): ResettableInterface
    {
        return $this->resettable;
    }

    public function supportsMultipleWorkers(): bool
    {
        return $this->storageConfig->isMultiProcessSafe();
    }

    public function descriptorsPerClient(): int
    {
        return 1 + $this->storageConfig->descriptorsPerConnection();
    }

    public function reloadInstances(): array
    {
        return $this->reloadInstances;
    }

    public function applyReload(ServerListenerOptionsInterface $reloaded): void
    {
        if (!$reloaded instanceof ServerOptions) {
            return;
        }

        $this->accessControlReloader->apply($reloaded);
    }

    public function directorySettings(): DirectorySettingsInterface
    {
        return $this->directorySettings;
    }

    public function requirements(): array
    {
        return $this->checks->requirements();
    }

    public function advisories(): array
    {
        return $this->checks->advisories();
    }

    public function servedAdvisories(): array
    {
        return $this->checks->servedAdvisories();
    }
}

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

use FreeDSx\Ldap\Server\Backend\NonResettable;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\NoDirectorySettings;
use FreeDSx\Ldap\Server\Initialization\StartupChecks;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * A proxy serves no local directory, so it has nothing to reset per fork and carries nothing across a reload.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ProxyListenerContributor implements ListenerContributorInterface
{
    public function __construct(private StartupChecks $checks) {}

    public function forkResettable(): ResettableInterface
    {
        return new NonResettable();
    }

    /**
     * Every connection gets its own upstream client, so nothing is shared between workers.
     */
    public function supportsMultipleWorkers(): bool
    {
        return true;
    }

    /**
     * Each client holds its own socket and its upstream connection.
     */
    public function descriptorsPerClient(): int
    {
        return 2;
    }

    public function reloadInstances(): array
    {
        return [];
    }

    public function applyReload(ServerListenerOptionsInterface $reloaded): void {}

    public function directorySettings(): DirectorySettingsInterface
    {
        return new NoDirectorySettings();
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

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
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\NoDirectorySettings;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use FreeDSx\Ldap\Server\Configuration\NoFollowedConfiguration;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;

/**
 * A proxy serves no local directory, so it has nothing to reset per fork and carries nothing across a reload.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ProxyListenerContributor implements ListenerContributorInterface
{
    public function __construct(private ConfigurationChecks $checks) {}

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

    public function adopt(): void {}

    public function followed(): FollowedConfigurationInterface
    {
        return new NoFollowedConfiguration();
    }

    public function directorySettings(): DirectorySettingsInterface
    {
        return new NoDirectorySettings();
    }

    public function checks(): ConfigurationChecks
    {
        return $this->checks;
    }
}

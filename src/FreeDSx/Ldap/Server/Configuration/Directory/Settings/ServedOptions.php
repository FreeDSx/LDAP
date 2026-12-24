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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;

/**
 * The options a server serves: the configured options with the settings the directory owns applied over a copy.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServedOptions
{
    public function __construct(
        private DirectorySettingsInterface $settings,
        private StartupTaskRunnerInterface $startupTasks,
    ) {}

    public function of(ServerListenerOptionsInterface $options): ServerListenerOptionsInterface
    {
        if (!$options instanceof ServerOptions || !$this->settings->ownsAny()) {
            return $options;
        }

        $served = clone $options;
        $settings = $this->settings;

        // The runner provides the runtime context a storage read needs, such as a coroutine under Swoole.
        $this->startupTasks->run(static fn() => $settings->applyTo($served));

        return $served;
    }
}

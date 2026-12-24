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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;

/**
 * Reads the settings a container serves under, for the container to be built with.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServedSettingsReader
{
    public function __construct(
        private DirectorySettingsInterface $settings,
        private StartupTaskRunnerInterface $startupTasks,
    ) {}

    /**
     * The settings as an instance to seed the container with, or nothing for a server with no directory.
     *
     * @return array<class-string, object>
     *
     * @throws InvalidArgumentException when a stored setting holds a value its section does not accept
     */
    public function instancesFor(ServerListenerOptionsInterface $options): array
    {
        if (!$options instanceof ServerOptions || !$this->settings->ownsAny()) {
            return [];
        }

        $settings = $this->settings;

        // The runner provides the runtime context a storage read needs, such as a coroutine under Swoole.
        return [
            ServedSettings::class => $this->startupTasks->run(
                static fn(): ServedSettings => $settings->servedOver($options),
            ),
        ];
    }
}

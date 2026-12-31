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
use FreeDSx\Ldap\Schema\ResolvedSchema;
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
    public function __construct(private DirectorySettingsInterface $settings) {}

    /**
     * The settings and schema to seed the container with, or nothing for a server with no directory.
     *
     * @return array<class-string, object>
     *
     * @throws InvalidArgumentException when a stored setting or definition is not one the server can use
     */
    public function instancesFor(ServerListenerOptionsInterface $options): array
    {
        if (!$options instanceof ServerOptions || !$this->settings->ownsAny()) {
            return [];
        }

        return [
            ResolvedSchema::class => $this->settings->servedSchema(),
            ServedSettings::class => $this->settings->servedOver($options),
        ];
    }
}

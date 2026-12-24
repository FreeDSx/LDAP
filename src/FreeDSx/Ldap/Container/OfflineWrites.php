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

namespace FreeDSx\Ldap\Container;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Write\Replay\WriteRequestReplayer;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettingsReader;
use FreeDSx\Ldap\ServerOptions;

/**
 * Builds the offline writers under the served settings, as a running server builds each generation it serves.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OfflineWrites
{
    /**
     * @param array<class-string, object> $carried What a generation shares with the container it came from.
     */
    public function __construct(
        private ServerOptions $options,
        private ServedSettingsReader $settings,
        private ContainerReloadFactory $containers,
        private array $carried,
    ) {}

    /**
     * @throws RuntimeException when the server is a read-only replica, whose content its provider owns
     */
    public function assertMayImport(): void
    {
        if (!$this->options->isReadOnly()) {
            return;
        }

        throw new RuntimeException('A read-only replica cannot be written locally; write to the provider instead.');
    }

    public function importer(bool $ignoreStoredSettings): LdapImporter
    {
        return $this->generation($ignoreStoredSettings)->get(LdapImporter::class);
    }

    public function replayer(bool $ignoreStoredSettings): WriteRequestReplayer
    {
        return $this->generation($ignoreStoredSettings)->get(WriteRequestReplayer::class);
    }

    private function generation(bool $ignoreStoredSettings): Container
    {
        return $this->containers->rebuild(
            $this->options,
            $ignoreStoredSettings
                ? $this->carried
                : $this->settings->instancesFor($this->options) + $this->carried,
        );
    }
}

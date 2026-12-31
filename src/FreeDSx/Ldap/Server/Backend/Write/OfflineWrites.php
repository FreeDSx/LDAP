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

namespace FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\ContainerReloadFactory;
use FreeDSx\Ldap\Container\OpenedStorage;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RecordRefusedException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Ldif\LdifChangeRecord;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DrainableWritesInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedStream;
use FreeDSx\Ldap\Server\Backend\Write\Replay\ReplayOptions;
use FreeDSx\Ldap\Server\Backend\Write\Replay\WriteRequestReplayer;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\InitialSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettingsReader;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;

/**
 * Writes to the directory without a client, under the settings and schema a running server would serve.
 *
 * Note: This only uses the container because the settings and schema must be read from storage before the services that
 * write can be built. It is an exception that other classes should not follow.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OfflineWrites
{
    public function __construct(
        private ServerOptions $options,
        private ContainerReloadFactory $containers,
        private OpenedStorage $storage,
    ) {}

    /**
     * @throws RuntimeException when the server is a read-only replica, or its configuration is refused
     * @throws InvalidArgumentException when a stored setting or schema cannot be used
     * @throws OperationException when the import is refused
     */
    public function import(
        SeedStream $stream,
        SeedOptions $options,
    ): void {
        if ($this->options->isReadOnly()) {
            throw new RuntimeException('A read-only replica cannot be written locally; write to the provider instead.');
        }
        $container = $this->prepared($options->isIgnoreStoredSettings());

        try {
            $container->get(LdapImporter::class)->importEntries(
                $stream->entries(),
                $options->getCreatorDn(),
                $options->isIgnoreValidation(),
                $options->isSkipExisting(),
            );
        } finally {
            self::drainWrites($container);
        }
    }

    /**
     * @param iterable<LdifChangeRecord> $changes
     *
     * @throws RuntimeException when the configuration is refused
     * @throws InvalidArgumentException when a stored setting or schema cannot be used
     * @throws RecordRefusedException when a change is refused
     */
    public function replay(
        iterable $changes,
        ReplayOptions $options,
    ): void {
        $container = $this->prepared($options->isIgnoreStoredSettings());

        try {
            $container->get(WriteRequestReplayer::class)->apply($changes);
        } finally {
            self::drainWrites($container);
        }
    }

    private function prepared(bool $ignoreStoredSettings): Container
    {
        $container = $ignoreStoredSettings
            ? $this->underInitialSettings()
            : $this->underStoredSettings();
        $container->get(DirectoryPreparationInterface::class)->prepareToWrite();

        return $container;
    }

    private function underStoredSettings(): Container
    {
        $settings = $this->containerWith([])->get(ServedSettingsReader::class);

        return $this->containerWith($settings->instancesFor($this->options));
    }

    /**
     * Leaves out a stored schema only when it cannot be used.
     */
    private function underInitialSettings(): Container
    {
        $container = $this->containerWith([]);

        try {
            $container->get(ResolvedSchema::class);
        } catch (UnreadableEntryException) {
            return $this->containerWith([
                ResolvedSchema::class => $container->get(InitialSchemas::class)->resolved(),
            ]);
        }

        return $container;
    }

    /**
     * @param array<class-string, object> $instances
     */
    private function containerWith(array $instances): Container
    {
        return $this->containers->rebuild(
            $this->options,
            $instances + $this->storage->instances(),
        );
    }

    /**
     * Under Swoole a writer still waiting for work would hold open the scope it was spawned in.
     */
    private static function drainWrites(Container $container): void
    {
        $writes = $container->get(WriteEntryInterface::class);

        if ($writes instanceof DrainableWritesInterface) {
            $writes->drainWrites();
        }
    }
}

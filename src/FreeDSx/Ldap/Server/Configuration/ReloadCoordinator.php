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

namespace FreeDSx\Ldap\Server\Configuration;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\NoDirectorySettings;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;
use Throwable;

use function array_map;
use function sort;

/**
 * Drives the config reload process.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ReloadCoordinator
{
    public function __construct(
        private readonly DirectorySettingsInterface $directorySettings = new NoDirectorySettings(),
        private readonly AttributeTypeSpelling $spelling = new AttributeTypeSpelling(new Schema()),
    ) {}

    /**
     * Returns the options and factory to adopt for new connections, or null with nothing to reload or on a failure.
     *
     * @param Closure(ServerListenerOptionsInterface): ServerProtocolFactoryInterface $protocolFactoryProvider
     * @param array<string, mixed> $context
     */
    public function reload(
        ServerListenerOptionsInterface $current,
        Closure $protocolFactoryProvider,
        array $context = [],
    ): ?ReloadResult {
        $newOptions = $this->servedOptions(
            $current,
            $context,
        );

        if ($newOptions === null) {
            return null;
        }

        $protocolFactory = $this->rebuild(
            $newOptions,
            $protocolFactoryProvider,
            $context,
            self::events($current),
        );
        if ($protocolFactory === null) {
            return null;
        }

        self::events($current)->record(
            ServerEvent::ReloadApplied,
            $context,
        );

        return new ReloadResult(
            $newOptions,
            $protocolFactory,
        );
    }

    /**
     * Returns a factory of the options and what the directory stores now, or null on a failure.
     *
     * @param Closure(ServerListenerOptionsInterface): ServerProtocolFactoryInterface $protocolFactoryProvider
     * @param array<string, mixed> $context
     */
    public function rebuild(
        ServerListenerOptionsInterface $options,
        Closure $protocolFactoryProvider,
        array $context,
        EventLogger $events,
    ): ?ServerProtocolFactoryInterface {
        try {
            return $protocolFactoryProvider($options);
        } catch (Throwable $e) {
            $events->record(
                ServerEvent::ReloadFailed,
                $context,
                cause: $e,
            );

            return null;
        }
    }

    /**
     * Runs only the configured reloader, for a process whose open connections follow a reload.
     *
     * @param array<string, mixed> $context
     */
    public function reloadOptions(
        ServerListenerOptionsInterface $current,
        array $context = [],
    ): ?ServerOptions {
        if (!$current instanceof ServerOptions) {
            self::events($current)->record(
                ServerEvent::ReloadIgnored,
                $context + [EventContext::REASON => 'unsupported'],
            );

            return null;
        }

        $reloader = $current->getConfigReloader();

        if ($reloader === null) {
            self::events($current)->record(
                ServerEvent::ReloadIgnored,
                $context + [EventContext::REASON => 'no_reloader'],
            );

            return null;
        }

        try {
            return $this->reloadKeepingFixedSettings(
                $current,
                $reloader,
            );
        } catch (Throwable $e) {
            self::events($current)->record(
                ServerEvent::ReloadFailed,
                $context,
                cause: $e,
            );

            return null;
        }
    }

    /**
     * Whether the options carry a reloader to run, or the directory owns settings to read again.
     */
    public function canReload(ServerListenerOptionsInterface $current): bool
    {
        return $this->hasReloader($current)
            || ($current instanceof ServerOptions && $this->directorySettings->ownsAny());
    }

    /**
     * Whether the options carry a reloader, whose outcome open connections follow too.
     */
    public function hasReloader(ServerListenerOptionsInterface $current): bool
    {
        return $current instanceof ServerOptions
            && $current->getConfigReloader() !== null;
    }

    /**
     * The options for new connections, which stay as they are when only the settings the directory owns reload.
     *
     * @param array<string, mixed> $context
     */
    private function servedOptions(
        ServerListenerOptionsInterface $current,
        array $context,
    ): ?ServerOptions {
        $onlyDirectoryReloads = $current instanceof ServerOptions
            && $current->getConfigReloader() === null
            && $this->directorySettings->ownsAny();

        return $onlyDirectoryReloads
            ? $current
            : $this->reloadOptions(
                $current,
                $context,
            );
    }

    /**
     * Refuses a reload that changes a setting fixed when the server started, of the new options or the running ones.
     *
     * @throws Throwable
     */
    private function reloadKeepingFixedSettings(
        ServerOptions $current,
        ConfigReloaderInterface $reloader,
    ): ServerOptions {
        // Taken first, since a reloader may change the running options in place.
        $database = $current->getDatabaseConfig();
        $declared = $database->getNamingContexts();
        $namingContexts = $this->namingContextsOf($current);
        $replication = $current->getReplicationConfig();
        $network = clone $current->getNetworkConfig();

        try {
            $reloaded = $reloader->reload($current);
            $reloaded->runSetupFile();

            foreach ([$reloaded, $current] as $options) {
                $this->assertSameNamingContexts(
                    $namingContexts,
                    $options,
                );
                self::assertSameReplicationRole(
                    $replication->isConsumer(),
                    $options,
                );
                self::assertSameClientCertificates(
                    $network,
                    $options->getNetworkConfig(),
                );
            }
        } catch (Throwable $e) {
            // The running options keep the database, naming contexts, replication and network they started with.
            $current->setDatabaseConfig($database->setNamingContexts($declared));
            $current->setReplicationConfig($replication);
            $current->setNetworkConfig($network);

            throw $e;
        }

        return $reloaded;
    }

    /**
     * The data sync and the gates guarding a replica's tree run for the role the server started with.
     *
     * @throws RuntimeException
     */
    private static function assertSameReplicationRole(
        bool $isConsumer,
        ServerOptions $options,
    ): void {
        if ($isConsumer === $options->getReplicationConfig()->isConsumer()) {
            return;
        }

        throw new RuntimeException('The replication role cannot change on a reload; restart the server to change it.');
    }

    /**
     * The listener keeps asking for certificates the way it did when the server started.
     *
     * @throws RuntimeException
     */
    private static function assertSameClientCertificates(
        NetworkConfig $started,
        NetworkConfig $network,
    ): void {
        $isSame = $started->getClientCertificates() === $network->getClientCertificates()
            && $started->getSslCaCert() === $network->getSslCaCert();
        if ($isSame) {
            return;
        }

        throw new RuntimeException(
            'The client certificate settings cannot change on a reload; restart the server to change them.',
        );
    }

    /**
     * The stored entries were placed in the contexts the server started with.
     *
     * @param list<string> $namingContexts
     * @throws RuntimeException
     */
    private function assertSameNamingContexts(
        array $namingContexts,
        ServerOptions $options,
    ): void {
        if ($namingContexts === $this->namingContextsOf($options)) {
            return;
        }

        throw new RuntimeException('The naming contexts cannot change on a reload; restart the server to change them.');
    }

    /**
     * Spelled in the schema's primary type names, as the server holds them.
     *
     * @return list<string>
     */
    private function namingContextsOf(ServerOptions $options): array
    {
        $suffixes = array_map(
            fn(Dn $suffix): string => $this->spelling->dn($suffix)->normalizedString(),
            $options->getDatabaseConfig()->getNamingContexts(),
        );
        sort($suffixes);

        return $suffixes;
    }

    private static function events(ServerListenerOptionsInterface $current): EventLogger
    {
        return new EventLogger(
            $current->getLogger(),
            $current->getEventLogPolicy(),
        );
    }
}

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
use FreeDSx\Ldap\Server\Configuration\Directory\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\NoDirectorySettings;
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

        try {
            $protocolFactory = $protocolFactoryProvider($newOptions);
        } catch (Throwable $e) {
            self::events($current)->record(
                ServerEvent::ReloadFailed,
                $context,
                cause: $e,
            );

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
            return self::reloadKeepingNamingContexts(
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
        return $this->canFollow($current)
            || ($current instanceof ServerOptions && $this->directorySettings->ownsAny());
    }

    /**
     * Whether open connections have a reload to follow: only a config reloader gives them one.
     */
    public function canFollow(ServerListenerOptionsInterface $current): bool
    {
        return $current instanceof ServerOptions
            && $current->getConfigReloader() !== null;
    }

    /**
     * The options new connections are served under, where the settings the directory owns take the reloader's place.
     *
     * @param array<string, mixed> $context
     */
    private function servedOptions(
        ServerListenerOptionsInterface $current,
        array $context,
    ): ?ServerOptions {
        if (!$current instanceof ServerOptions || !$this->directorySettings->ownsAny()) {
            return $this->reloadOptions(
                $current,
                $context,
            );
        }

        $reloaded = $current->getConfigReloader() === null
            ? clone $current
            : $this->reloadOptions(
                $current,
                $context,
            );

        if ($reloaded === null) {
            return null;
        }

        try {
            $this->directorySettings->applyTo($reloaded);
        } catch (Throwable $e) {
            self::events($current)->record(
                ServerEvent::ReloadFailed,
                $context,
                cause: $e,
            );

            return null;
        }

        return $reloaded;
    }

    /**
     * Refuses a reload that changes the naming contexts, of the new options or of the running ones.
     *
     * @throws Throwable
     */
    private static function reloadKeepingNamingContexts(
        ServerOptions $current,
        ConfigReloaderInterface $reloader,
    ): ServerOptions {
        // Taken first, since a reloader may change the running options in place.
        $database = $current->getDatabaseConfig();
        $declared = $database->getNamingContexts();
        $namingContexts = self::namingContextsOf($current);

        try {
            $reloaded = $reloader->reload($current);
            self::assertSameNamingContexts(
                $namingContexts,
                $reloaded,
            );
            self::assertSameNamingContexts(
                $namingContexts,
                $current,
            );
        } catch (Throwable $e) {
            // The running options keep the database config and naming contexts they started with.
            $current->setDatabaseConfig($database->setNamingContexts($declared));

            throw $e;
        }

        return $reloaded;
    }

    /**
     * The stored entries were placed in the contexts the server started with.
     *
     * @param list<string> $namingContexts
     * @throws RuntimeException
     */
    private static function assertSameNamingContexts(
        array $namingContexts,
        ServerOptions $options,
    ): void {
        if ($namingContexts === self::namingContextsOf($options)) {
            return;
        }

        throw new RuntimeException('The naming contexts cannot change on a reload; restart the server to change them.');
    }

    /**
     * Spelled in the schema's primary type names, as the server holds them.
     *
     * @return list<string>
     */
    private static function namingContextsOf(ServerOptions $options): array
    {
        $spelling = new AttributeTypeSpelling($options->getSchema());
        $suffixes = array_map(
            static fn(Dn $suffix): string => $spelling->dn($suffix)->normalizedString(),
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

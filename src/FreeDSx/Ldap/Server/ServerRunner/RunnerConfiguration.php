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

namespace FreeDSx\Ldap\Server\ServerRunner;

use Closure;
use FreeDSx\Ldap\Container\OpenedSession;
use FreeDSx\Ldap\Protocol\RequestDispatcher;
use FreeDSx\Ldap\Protocol\Session\SessionResumerInterface;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use FreeDSx\Ldap\Server\Configuration\NoFollowedConfiguration;
use FreeDSx\Ldap\Server\Configuration\ReloadCoordinator;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

use function time;

/**
 * The configuration a runner process serves under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class RunnerConfiguration implements SessionResumerInterface
{
    /**
     * How long a failed reload holds back the ones clients cause.
     */
    private const CLIENT_RELOAD_SECONDS = 10;

    private EventLogger $events;

    private bool $isFollowed = false;

    private ?int $failedAt = null;

    /**
     * @param Closure(ServerListenerOptionsInterface, bool=): ServerProtocolFactoryInterface $protocolFactoryProvider
     */
    public function __construct(
        private ServerListenerOptionsInterface $options,
        private ServerProtocolFactoryInterface $protocolFactory,
        private readonly Closure $protocolFactoryProvider,
        private readonly FollowedConfigurationInterface $followed = new NoFollowedConfiguration(),
        private readonly ReloadCoordinator $coordinator = new ReloadCoordinator(),
    ) {
        $this->events = self::eventLoggerFor($options);
    }

    public function options(): ServerListenerOptionsInterface
    {
        return $this->options;
    }

    public function protocolFactory(): ServerProtocolFactoryInterface
    {
        return $this->protocolFactory;
    }

    /**
     * Rebuilt by a reload, so a reloaded logger or event log policy reaches the runner's own events.
     */
    public function events(): EventLogger
    {
        return $this->events;
    }

    /**
     * Whether a reload could change anything: it needs a config reloader or settings the directory owns.
     */
    public function canReload(): bool
    {
        return $this->coordinator->canReload($this->options);
    }

    /**
     * Clients can cause a reload at will, and one that just failed would most likely fail again.
     */
    public function canReloadForClient(): bool
    {
        return $this->failedAt === null
            || time() - $this->failedAt >= self::CLIENT_RELOAD_SECONDS;
    }

    /**
     * Whether the last reload left the connections of other processes something to follow.
     */
    public function isFollowed(): bool
    {
        return $this->isFollowed;
    }

    /**
     * Replaces what connections are served under; a failure keeps the options but applies what the directory stores.
     *
     * @param array<string, mixed> $context
     * @return bool whether a new configuration was adopted
     */
    public function reload(array $context): bool
    {
        $revision = $this->followed->revision();
        $result = $this->coordinator->reload(
            $this->options,
            $this->protocolFactoryProvider,
            $context,
        );

        if ($result === null) {
            $this->adoptStoredSchema($context);
            $this->reread();
            $this->isFollowed = $this->followed->revision() !== $revision;
            $this->failedAt = time();

            return false;
        }

        $this->failedAt = null;
        $this->options = $result->options;
        $this->protocolFactory = $result->protocolFactory;
        $this->events = self::eventLoggerFor($this->options);
        $this->isFollowed = $this->coordinator->hasReloader($this->options)
            || $this->followed->revision() !== $revision;

        return true;
    }

    /**
     * For a process that serves only the connections it already has: runs any reloader and has them follow the outcome.
     *
     * @param array<string, mixed> $context
     * @return bool whether its connections can stay open, which only a failed reload prevents
     */
    public function follow(array $context): bool
    {
        $options = $this->coordinator->hasReloader($this->options)
            ? $this->coordinator->reloadOptions(
                $this->options,
                $context,
            )
            : $this->options;

        if ($options === null) {
            return false;
        }

        $this->reread();
        $this->events->record(
            ServerEvent::ClientReloadFollowed,
            $context,
        );

        return true;
    }

    /**
     * For a process that serves one connection: continues its session under what the directory stores now.
     */
    public function resume(OpenedSession $session): RequestDispatcher
    {
        // The process that accepted the connection has already recorded what the configuration warns about.
        $withWarnings = false;

        $dispatcher = ($this->protocolFactoryProvider)(
            $this->options,
            $withWarnings,
        )->resume($session);
        // The access rules may have changed after they were read for the switch.
        $this->reread();

        return $dispatcher;
    }

    /**
     * Has the connections of this process follow what the directory stores now.
     */
    public function reread(): void
    {
        $this->followed->reread();
    }

    /**
     * Uses a changed schema with the options already running, for a reloader that failed.
     *
     * @param array<string, mixed> $context
     */
    private function adoptStoredSchema(array $context): void
    {
        // Without a reloader the same options would fail again.
        if (!$this->coordinator->hasReloader($this->options)) {
            return;
        }
        if ($this->followed->isStoredSchema($this->protocolFactory->schemaFingerprint())) {
            return;
        }

        $this->protocolFactory = $this->coordinator->rebuild(
            $this->options,
            $this->protocolFactoryProvider,
            $context,
            $this->events,
        ) ?? $this->protocolFactory;
    }

    private static function eventLoggerFor(ServerListenerOptionsInterface $options): EventLogger
    {
        return new EventLogger(
            $options->getLogger(),
            $options->getEventLogPolicy(),
        );
    }
}

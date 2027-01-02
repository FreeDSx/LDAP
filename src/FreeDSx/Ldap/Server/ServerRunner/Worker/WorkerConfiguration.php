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

namespace FreeDSx\Ldap\Server\ServerRunner\Worker;

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ReloadNotAdoptedReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ReloadRounds;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ReloadStep;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * A worker's configuration, which follows each reload round its pool asks for.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerConfiguration
{
    /**
     * The newest round this worker has tried to apply.
     */
    private int $seenRound = 0;

    /**
     * The round whose configuration this worker serves.
     */
    private int $adoptedRound = 0;

    public function __construct(
        private readonly RunnerConfiguration $configuration,
        private readonly ReloadRounds $reloadRounds,
    ) {}

    public function options(): ServerListenerOptionsInterface
    {
        return $this->configuration->options();
    }

    public function protocolFactory(): ServerProtocolFactoryInterface
    {
        return $this->configuration->protocolFactory();
    }

    public function events(): EventLogger
    {
        return $this->configuration->events();
    }

    /**
     * Reads the configuration once any reload was asked for, since a round may still be applying; this applies no round.
     *
     * @param array<string, scalar> $context
     */
    public function adoptOnStart(array $context): void
    {
        $this->seenRound = $this->reloadRounds->newest(ReloadStep::Requested);
        if ($this->seenRound === 0 || !$this->configuration->canReload()) {
            return;
        }

        $this->reloadRounds->record(
            ReloadStep::Begun,
            $this->seenRound,
        );
        if ($this->configuration->reload($context)) {
            $this->adoptedRound = $this->seenRound;
            $this->reloadRounds->record(
                ReloadStep::StartedWith,
                $this->seenRound,
            );

            return;
        }
        // A worker failing a round no worker adopted keeps the startup options, as every other worker kept its own.
        if ($this->isCurrent()) {
            return;
        }

        $this->events()->record(
            ServerEvent::ReloadNotAdopted,
            $context + [EventContext::REASON => ReloadNotAdoptedReason::Restarted->value],
        );
    }

    /**
     * Reloads for a round the pool asked for that this worker has not tried yet; a failure keeps the configuration.
     *
     * @param array<string, scalar> $context
     * @return bool whether a new configuration was adopted
     */
    public function catchUp(array $context): bool
    {
        $round = $this->reloadRounds->newest(ReloadStep::Requested);
        if ($round <= $this->seenRound) {
            return false;
        }

        $this->seenRound = $round;
        $this->reloadRounds->record(
            ReloadStep::Begun,
            $round,
        );
        if (!$this->configuration->reload($context)) {
            return false;
        }
        $this->adoptedRound = $round;
        $this->reloadRounds->record(
            ReloadStep::Applied,
            $round,
        );

        return true;
    }

    /**
     * Whether another worker applied a round this worker tried and could not, leaving it on an older configuration.
     */
    public function isBehind(): bool
    {
        $applied = $this->reloadRounds->newest(ReloadStep::Applied);

        return $this->adoptedRound < $applied && $this->seenRound >= $applied;
    }

    /**
     * Whether this worker serves the newest configuration any worker has applied or started with.
     */
    public function isCurrent(): bool
    {
        return $this->adoptedRound >= $this->reloadRounds->newest(ReloadStep::Applied)
            && $this->adoptedRound >= $this->reloadRounds->newest(ReloadStep::StartedWith);
    }
}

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

namespace FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\CancelRequestException;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\OutsideSharedConfigurationException;
use FreeDSx\Ldap\Exception\ServerOwnedContextException;
use FreeDSx\Ldap\Exception\UnresolvedReplicaMovesException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\CrossContextMoveException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutsideNamingContextException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BackoffSleeper;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedRunnableInterface;
use FreeDSx\Ldap\Server\System\Process\Signals\ShutdownSignalsInterface;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;
use FreeDSx\Socket\Exception\IdleTimeoutException;
use Throwable;

/**
 * Keeps a local replica in sync with an upstream primary over RFC 4533.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class LdapReplica implements LongLivedRunnableInterface
{
    public const TASK_NAME = 'replica-sync';

    public const SHARED_CONFIG_TASK_NAME = 'replica-shared-config-sync';

    /**
     * How long a halted daemon sleeps between checks for shutdown, whatever the reconnect backoff.
     */
    private const HALTED_PAUSE_SECONDS = 1.0;

    /**
     * How long a replica sleeps between checks for the schema its first sync waits for.
     */
    private const SCHEMA_PAUSE_SECONDS = 0.25;

    private bool $stopping = false;

    /**
     * Set once the primary sends what the replica cannot hold; no retry would change that.
     */
    private bool $halted = false;

    /**
     * Set while a completed refresh waits for the checkpoint to hold its cookie before it counts as progress.
     */
    private bool $refreshAwaitsCheckpoint = false;

    private ?LdapClient $client = null;

    /**
     * @param ?ShutdownSignalsInterface $signals null when a host server owns SIGTERM and drives {@see stop()} instead
     */
    public function __construct(
        private readonly PrimaryConnectionFactory $connectionFactory,
        private readonly ReplicaConsumer $consumer,
        private readonly BackoffSleeper $backoff,
        private readonly ReplicaStatusTracker $status,
        private readonly ?ShutdownSignalsInterface $signals = null,
        private readonly EventLogger $events = new EventLogger(null),
    ) {}

    /**
     * Consume from the primary until a shutdown signal, reconnecting with bounded backoff on failure.
     */
    public function run(): void
    {
        $this->signals?->onShutdown($this->stop(...));

        try {
            while (!$this->stopping) {
                $this->attemptSync();
            }
        } finally {
            $this->status->stopped();
        }
    }

    /**
     * Stop the daemon and break any in-progress listen; safe to call from a signal handler or another task.
     */
    public function stop(): void
    {
        $this->stopping = true;
        $this->backoff->stop();
        // A merely disconnected client reopens on its next request, unbound and in the clear.
        $this->client?->close();
    }

    private function attemptSync(): void
    {
        // A halted daemon stays up until shutdown, as the process supervising it treats an early exit as a failure.
        if ($this->halted) {
            $this->backoff->pause(self::HALTED_PAUSE_SECONDS);

            return;
        }

        try {
            $this->sync();
        } catch (CancelRequestException) {
            // A shutdown was requested; listen() was cancelled cleanly by the entry handler.
        } catch (OutsideNamingContextException $e) {
            $this->halt(
                'outside_naming_context',
                $e->dn,
                $e,
            );
        } catch (ServerOwnedContextException $e) {
            $this->halt(
                'server_owned_context',
                $e->dn,
                $e,
            );
        } catch (CrossContextMoveException $e) {
            $this->halt(
                'cross_context_move',
                $e->dn,
                $e,
            );
        } catch (OutsideSharedConfigurationException $e) {
            $this->halt(
                'outside_shared_configuration',
                $e->dn,
                $e,
            );
        } catch (UnresolvedReplicaMovesException $e) {
            // The content is reloaded at once, as waiting would not place the entries.
            $this->recordFailure([
                EventContext::REASON => 'unplaced_entries',
                EventContext::UNPLACED => $e->unplaced,
                EventContext::BACKOFF_SECONDS => 0,
            ]);
            $this->consumer->reloadNext();
        } catch (ConnectionException $e) {
            $this->afterConnectionLost($e);
        } catch (OperationException $e) {
            $this->afterRefusal($e);
        } catch (Throwable $e) {
            $this->waitAfterFailure($e);
        }
    }

    /**
     * A primary serves the shared configuration only to a registered node, which no retry of this identity becomes.
     */
    private function afterRefusal(OperationException $e): void
    {
        $notANode = $e->getCode() === ResultCode::UNWILLING_TO_PERFORM
            && $this->connectionFactory->syncsSharedConfiguration();

        if (!$notANode) {
            $this->waitAfterFailure($e);

            return;
        }

        $this->halt(
            'not_a_node',
            ConfigDn::Shared->dn(),
            $e,
        );
    }

    /**
     * A persisting sync that times out reconnects at once, as a primary that sends no keepalives goes quiet while idle.
     */
    private function afterConnectionLost(ConnectionException $e): void
    {
        if ($this->stopping) {
            return;
        }
        if (!$e->getPrevious() instanceof IdleTimeoutException || $this->status->state() !== ReplicaState::Persisting) {
            $this->waitAfterFailure($e);

            return;
        }

        $this->events->record(ServerEvent::ReplicaIdleReconnect);
    }

    private function sync(): void
    {
        $this->status->connecting();
        $cookie = $this->consumer->startingCookie();

        // Held before it connects, for a stop to reach it while the primary keeps it waiting.
        $client = $this->connectionFactory->makeClient();
        $this->client = $client;

        try {
            // A stop that came any earlier had no client to close.
            if ($this->stopping) {
                return;
            }
            $this->listen(
                $client,
                $cookie,
            );
        } finally {
            $this->client = null;
            // A read that timed out leaves the connection open, and the next sync opens its own.
            $client->close();
        }
    }

    private function listen(
        LdapClient $client,
        ?string $cookie,
    ): void {
        $syncRepl = $this->connectionFactory->connectSyncRepl($client);
        $syncRepl
            ->useCookie($cookie)
            ->useCookieHandler($this->persistCookie(...))
            ->useIdSetHandler($this->applyIdSet(...))
            ->useRefreshDoneHandler($this->reconcileRefresh(...))
            ->useRefreshRequiredHandler($this->startRefresh(...));
        $this->waitForSchema();

        // The connection may have been ready just before the stop closed it.
        if ($this->stopping) {
            return;
        }
        $this->connectionFactory->nameSchema($syncRepl);
        $this->startRefresh($cookie);
        $syncRepl->listen($this->applyEntry(...));
    }

    /**
     * Waits only once connected because a primary it cannot reach must still count as a failure.
     */
    private function waitForSchema(): void
    {
        while (!$this->stopping && $this->connectionFactory->isAwaitingSchema()) {
            $this->backoff->pause(self::SCHEMA_PAUSE_SECONDS);
        }
    }

    /**
     * A failure caused by a shutdown ends the loop without waiting out the backoff.
     */
    private function waitAfterFailure(Throwable $e): void
    {
        if ($this->stopping) {
            return;
        }

        $this->recordFailure(
            [
                EventContext::REASON => 'error',
                EventContext::BACKOFF_SECONDS => $this->backoff->delay(),
            ],
            $e,
        );
        $this->backoff->wait();
    }

    /**
     * Stops consuming for good once the primary sends an entry the replica cannot hold under any context it may write.
     */
    private function halt(
        string $reason,
        Dn $dn,
        Throwable $cause,
    ): void {
        $state = $this->status->state();
        $this->halted = true;
        $this->status->stopped();
        $this->events->record(
            ServerEvent::ReplicaSyncHalted,
            [
                EventContext::REASON => $reason,
                EventContext::DN => $dn->toString(),
                EventContext::STATE => $state->value,
            ],
            cause: $cause,
        );
        // No later refresh will link what this one held back; its groups would otherwise read without members.
        $this->consumer->abandonRefresh();
    }

    /**
     * Counts the failure, and logs it with the state the sync was in when it failed.
     *
     * @param array<string, mixed> $context
     */
    private function recordFailure(
        array $context,
        ?Throwable $cause = null,
    ): void {
        $state = $this->status->state();

        $this->events->record(
            ServerEvent::ReplicaSyncFailed,
            $context + [
                EventContext::STATE => $state->value,
                EventContext::CONSECUTIVE_FAILURES => $this->status->failed(),
            ],
            cause: $cause,
        );
    }

    /**
     * A completed refresh carrying a new cookie counts as progress only once the checkpoint holds that cookie.
     */
    private function reconcileRefresh(Session $session): void
    {
        $this->consumer->reconcileRefresh($session);

        if ($session->hasRefreshCookie()) {
            $this->refreshAwaitsCheckpoint = true;

            return;
        }

        $this->creditRefresh();
    }

    private function startRefresh(?string $cookie): void
    {
        $this->refreshAwaitsCheckpoint = false;
        $this->consumer->startRefresh($cookie);
        $this->status->refreshing();
    }

    /**
     * A saved checkpoint marks progress, as the client only passes on a cookie once the changes it covers are applied.
     */
    private function persistCookie(string $cookie): void
    {
        $this->consumer->persistCookie($cookie);

        if ($this->refreshAwaitsCheckpoint) {
            $this->refreshAwaitsCheckpoint = false;
            $this->creditRefresh();

            return;
        }

        $this->status->succeeded();
    }

    /**
     * A refresh the replica can resume from restarts the backoff, since the session has caught up with the primary.
     */
    private function creditRefresh(): void
    {
        $this->backoff->reset();
        $this->status->succeeded();
    }

    private function applyEntry(
        SyncEntryResult $result,
        Session $session,
    ): void {
        if ($this->stopping) {
            throw new CancelRequestException();
        }

        $this->consumer->applyEntry(
            $result,
            $session,
        );
    }

    private function applyIdSet(
        SyncIdSetResult $result,
        Session $session,
    ): void {
        if ($this->stopping) {
            throw new CancelRequestException();
        }

        $this->consumer->applyIdSet(
            $result,
            $session,
        );
    }
}

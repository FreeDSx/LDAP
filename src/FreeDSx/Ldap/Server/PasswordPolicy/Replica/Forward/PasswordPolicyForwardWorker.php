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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward;

use FreeDSx\Ldap\Exception\ForwardStateException;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationSettingsSourceInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BackoffSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedRunnableInterface;
use FreeDSx\Ldap\Server\System\Process\Signals\ShutdownSignalsInterface;
use FreeDSx\Ldap\Sync\Consumer\Credential\Rotation\NodePasswordRotator;

/**
 * Runs the password-policy forwarder on a loop, changing the replica's own password between drains when asked to.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PasswordPolicyForwardWorker implements LongLivedRunnableInterface
{
    public const TASK_NAME = 'password-policy-forward';

    private bool $stopping = false;

    public function __construct(
        private readonly PasswordPolicyForwarder $forwarder,
        private readonly NodePasswordRotator $rotator,
        private readonly StoppableSleeperInterface $sleeper,
        private readonly BackoffSleeper $backoff,
        private readonly ReplicationSettingsSourceInterface $settings,
        private readonly ?ShutdownSignalsInterface $signals = null,
        private readonly EventLogger $events = new EventLogger(null),
    ) {}

    /**
     * Drain the queue until stopped, sleeping the poll interval between drains and backing off on delivery failure.
     */
    public function run(): void
    {
        $this->signals?->onShutdown($this->stop(...));

        while (!$this->stopping) {
            $this->rotateIfRequested();

            if ($this->stopping) {
                break;
            }
            $this->drain();
        }
    }

    /**
     * Stop the loop; safe to call from a signal handler or another coroutine.
     */
    public function stop(): void
    {
        $this->stopping = true;
        $this->sleeper->stop();
        $this->backoff->stop();
        $this->rotator->close();
        $this->forwarder->close();
    }

    private function drain(): void
    {
        try {
            $this->forwarder->forwardOnce();
            $this->backoff->reset();
            $this->sleeper->sleep($this->settings->current()->getForwardInterval());
        } catch (ForwardStateException $e) {
            // A forward broken off by the stop stays pending for the next start.
            if ($this->stopping) {
                return;
            }

            $this->events->record(
                ServerEvent::ReplicaForwardFailed,
                [EventContext::BACKOFF_SECONDS => $this->backoff->delay()],
                cause: $e,
            );
            $this->backoff->wait();
        }
    }

    private function rotateIfRequested(): void
    {
        if ($this->rotator->rotateIfRequested()) {
            $this->forwarder->disconnect();
        }
    }
}

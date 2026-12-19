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

namespace FreeDSx\Ldap\Protocol\Queue\Response;

use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;

/**
 * The control channel between the response writer (which polls the queue) and a streaming producer
 * (which reads the offered abandon/cancel signal after each yield).
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class Cancellation implements OperationSignalInterface
{
    private ?LdapMessageRequest $signal = null;

    private bool $observed = false;

    private ?SignalPoller $poller = null;

    private int $messageId = 0;

    private ?QueueWriterConfig $config = null;

    private float $dueAt = INF;

    /**
     * Lets a read poll for a signal itself, which the writer does before the stream is drained.
     */
    public function arm(
        SignalPoller $poller,
        int $messageId,
        QueueWriterConfig $config,
        float $now,
    ): void {
        $this->poller = $poller;
        $this->messageId = $messageId;
        $this->config = $config;
        $this->dueAt = $now + QueueWriterConfig::POLL_SECONDS;
    }

    public function dueAt(): float
    {
        return $this->dueAt;
    }

    /**
     * @inheritDoc
     */
    public function checkpoint(float $now): float
    {
        // A signal already offered is never polled for again, which would read past the requests queued behind it.
        if ($this->signal === null && $this->poller !== null && $now >= $this->dueAt) {
            $this->poll($now);
        }
        if ($this->signal !== null) {
            $this->observe();

            throw new OperationSignalledException();
        }

        return $this->dueAt;
    }

    /**
     * Polls the connection now and offers what it finds, putting off the next check by a read.
     */
    public function poll(float $now): void
    {
        if ($this->poller === null || $this->config === null) {
            return;
        }
        $this->dueAt = $now + QueueWriterConfig::POLL_SECONDS;

        $this->offer($this->poller->poll(
            $this->config,
            $this->messageId,
        ));
    }

    /**
     * The writer offers each poll result; nulls are ignored so a real signal is never overwritten.
     */
    public function offer(?LdapMessageRequest $signal): void
    {
        if ($signal === null) {
            return;
        }

        $this->signal = $signal;
        $this->observed = false;
    }

    /**
     * Whether a signal has been offered, without counting as the producer looking at it.
     */
    public function holdsSignal(): bool
    {
        return $this->signal !== null;
    }

    /**
     * Whether the offered signal leaves nobody to answer, without counting as the producer looking at it.
     */
    public function holdsAbandonOrUnbind(): bool
    {
        $request = $this->signal?->getRequest();

        return $request instanceof AbandonRequest || $request instanceof UnbindRequest;
    }

    public function isSignalled(): bool
    {
        return $this->observe() !== null;
    }

    public function isAbandoned(): bool
    {
        return $this->observe()?->getRequest() instanceof AbandonRequest;
    }

    public function isCanceled(): bool
    {
        return $this->observe()?->getRequest() instanceof CancelRequest;
    }

    /**
     * RFC 4511 3.1 leaves an operation in flight when the client unbinds with nobody to answer.
     */
    public function isUnbound(): bool
    {
        return $this->observe()?->getRequest() instanceof UnbindRequest;
    }

    public function signal(): ?LdapMessageRequest
    {
        return $this->observe();
    }

    /**
     * A Cancel offered after the producer last looked.
     */
    public function unobservedCancel(): ?LdapMessageRequest
    {
        if ($this->observed || !$this->signal?->getRequest() instanceof CancelRequest) {
            return null;
        }

        return $this->signal;
    }

    private function observe(): ?LdapMessageRequest
    {
        if ($this->signal !== null) {
            $this->observed = true;
        }

        return $this->signal;
    }
}

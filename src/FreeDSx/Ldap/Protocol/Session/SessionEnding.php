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

namespace FreeDSx\Ldap\Protocol\Session;

/**
 * Tracks how the session is ending, holding back an end that arrives while a request is processed.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SessionEnding
{
    private bool $isProcessing = false;

    private bool $isWaitingOnTheClient = false;

    private ?SessionEnd $heldEnd = null;

    private bool $isNotified = false;

    /**
     * Marks a request as being processed.
     */
    public function begin(): void
    {
        $this->isProcessing = true;
    }

    /**
     * Marks a request that may wait on the client as being processed.
     */
    public function beginWaitingOnTheClient(): void
    {
        $this->isWaitingOnTheClient = true;
    }

    /**
     * Whether the request being processed may wait on the client.
     */
    public function isWaitingOnTheClient(): bool
    {
        return $this->isWaitingOnTheClient;
    }

    /**
     * Holds the end while a request is processed, returning whether it was held.
     */
    public function hold(SessionEnd $end): bool
    {
        if (!$this->isProcessing) {
            return false;
        }
        $this->heldEnd ??= $end;

        return true;
    }

    /**
     * Marks the request as answered, returning the end held meanwhile, if any.
     */
    public function finish(): ?SessionEnd
    {
        $end = $this->heldEnd;
        $this->isProcessing = false;
        $this->isWaitingOnTheClient = false;
        $this->heldEnd = null;

        return $end;
    }

    /**
     * Marks the client as told why its session failed.
     */
    public function notified(): void
    {
        $this->isNotified = true;
    }

    /**
     * Whether the client was told why its session failed.
     */
    public function isNotified(): bool
    {
        return $this->isNotified;
    }
}

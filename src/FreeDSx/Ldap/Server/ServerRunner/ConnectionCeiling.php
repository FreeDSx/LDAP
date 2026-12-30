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

use function intdiv;
use function max;
use function min;

/**
 * The most clients a process can serve at once, whatever the connection limit allows.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConnectionCeiling
{
    /**
     * Descriptors a process needs besides its clients, such as its listener and storage files.
     */
    public const SPARE_DESCRIPTORS = 64;

    /**
     * Sockets a process waits on besides its clients, for a platform that counts no other open files.
     */
    public const SPARE_SOCKETS = 6;

    /**
     * @param ?int $watchableStreams The descriptors a process can wait on, or null without a limit.
     * @param int $spare How many of them are not for clients.
     * @param int $perClient How many of them each client takes.
     */
    public function __construct(
        private ?int $watchableStreams = null,
        private int $spare = self::SPARE_DESCRIPTORS,
        private int $perClient = 1,
    ) {}

    /**
     * The connection limit to enforce (zero or less is no limit).
     */
    public function applyTo(int $maxConnections): int
    {
        if ($this->watchableStreams === null) {
            return $maxConnections;
        }

        $clients = max(
            1,
            intdiv(
                $this->watchableStreams - $this->spare,
                $this->perClient,
            ),
        );

        return $maxConnections <= 0
            ? $clients
            : min(
                $maxConnections,
                $clients,
            );
    }

    public function isReachedBefore(int $maxConnections): bool
    {
        return $this->applyTo($maxConnections) !== $maxConnections;
    }

    public function watchableStreams(): ?int
    {
        return $this->watchableStreams;
    }
}

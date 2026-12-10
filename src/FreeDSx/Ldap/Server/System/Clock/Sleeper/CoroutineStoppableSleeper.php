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

namespace FreeDSx\Ldap\Server\System\Clock\Sleeper;

use Swoole\Coroutine\Channel;

use function max;

/**
 * Yields the current coroutine for the duration, or until a stop wakes it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class CoroutineStoppableSleeper implements StoppableSleeperInterface
{
    /**
     * Swoole waits must not be less than this (otherwise they do not wait at all).
     */
    private const MIN_SECONDS = 0.001;

    private bool $isStopped = false;

    /**
     * @var ?Channel<bool>
     */
    private ?Channel $wakeup = null;

    public function sleep(float $seconds): void
    {
        if ($this->isStopped || $seconds <= 0.0) {
            return;
        }

        $this->wakeup ??= new Channel(1);
        $this->wakeup->pop(max(
            $seconds,
            self::MIN_SECONDS,
        ));
    }

    public function stop(): void
    {
        $this->isStopped = true;

        // Closing wakes the waiting coroutine from any context, where a push outside a coroutine is a fatal error.
        $this->wakeup?->close();
    }
}

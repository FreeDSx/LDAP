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

namespace Tests\Support\FreeDSx\Ldap\Server\System\Process\BackgroundTask;

use Closure;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedRunnableInterface;

/**
 * Runs a callback as its long-lived work and counts the stops it receives.
 */
final class CallbackRunnable implements LongLivedRunnableInterface
{
    public int $stops = 0;

    /**
     * @param Closure(self): void $run
     */
    public function __construct(private readonly Closure $run) {}

    public function run(): void
    {
        ($this->run)($this);
    }

    public function stop(): void
    {
        $this->stops++;
    }
}

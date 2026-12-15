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

namespace Tests\Support\FreeDSx\Ldap\Server\System\Process;

use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\ProcessControlInterface;

use function in_array;

/**
 * Test process control that records each signal and reap without touching any process.
 */
final class RecordingProcessControl implements ProcessControlInterface
{
    /**
     * @var list<array{int, int}>
     */
    public array $signals = [];

    /**
     * @var list<array{list<int>, float}>
     */
    public array $reaps = [];

    /**
     * @var list<int>
     */
    public array $zombies = [];

    public function isZombie(int $pid): bool
    {
        return in_array(
            $pid,
            $this->zombies,
            true,
        );
    }

    public function signal(
        int $pid,
        int $signal,
    ): bool {
        $this->signals[] = [$pid, $signal];

        return true;
    }

    public function reap(
        array $pids,
        float $timeout,
    ): void {
        $this->reaps[] = [$pids, $timeout];
    }
}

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

namespace FreeDSx\Ldap\Server\ServerRunner\Swoole\Process;

use Swoole\Coroutine;
use Swoole\Coroutine\System;
use Swoole\Coroutine\WaitGroup;
use Swoole\Process;

use function file_get_contents;
use function sprintf;
use function strrpos;
use function substr;

/**
 * Signals and reaps child processes through Swoole, which works without the pcntl and posix extensions.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SwooleProcessControl implements ProcessControlInterface
{
    private const ZOMBIE_STATE = 'Z';

    /**
     * @param string $procDirectory Where Linux publishes each process's state, absent on other systems.
     */
    public function __construct(private readonly string $procDirectory = '/proc') {}

    public function isZombie(int $pid): bool
    {
        $stat = @file_get_contents(sprintf(
            '%s/%d/stat',
            $this->procDirectory,
            $pid,
        ));

        if ($stat === false) {
            return false;
        }

        // The state follows the command name, which is in parentheses and may itself hold spaces or parentheses.
        $nameEnd = strrpos(
            $stat,
            ')',
        );

        return $nameEnd !== false && substr(
            $stat,
            $nameEnd + 2,
            1,
        ) === self::ZOMBIE_STATE;
    }

    public function signal(
        int $pid,
        int $signal,
    ): bool {
        return @Process::kill(
            $pid,
            $signal,
        );
    }

    public function reap(
        array $pids,
        float $timeout,
    ): void {
        $waiting = new WaitGroup();
        // Waiting on each pid returns once those children exit, where waiting on any would also wait for unrelated ones.
        foreach ($pids as $pid) {
            $waiting->add();
            Coroutine::create(static function () use ($pid, $timeout, $waiting): void {
                try {
                    System::waitPid(
                        $pid,
                        $timeout,
                    );
                } finally {
                    $waiting->done();
                }
            });
        }
        $waiting->wait();
    }
}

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

use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedRunnableInterface;
use RuntimeException;

use function file_exists;
use function getmypid;
use function posix_kill;
use function unlink;

use const SIGKILL;

/**
 * A long-lived task that throws, or kills its own process, while a fault file exists and otherwise runs until stopped.
 *
 * Functions that wait are left unimported, since the JIT can bind an imported one before something else may hook it (such as Swoole).
 */
final class FaultFileTask implements LongLivedRunnableInterface
{
    public const NAME = 'fault-file-task';

    private const POLL_MICROSECONDS = 50_000;

    private bool $isStopped = false;

    /**
     * @param bool $killsProcess Whether the fault kills the process running the task, as a fatal error would.
     */
    public function __construct(
        private readonly string $faultFile,
        private readonly bool $killsProcess = false,
    ) {}

    public function run(): void
    {
        while (!$this->isStopped) {
            if (file_exists($this->faultFile)) {
                $this->fail();
            }

            usleep(self::POLL_MICROSECONDS);
        }
    }

    public function stop(): void
    {
        $this->isStopped = true;
    }

    private function fail(): never
    {
        if ($this->killsProcess) {
            // Removed first for the replacement process to run the task rather than die too.
            unlink($this->faultFile);
            posix_kill(
                (int) getmypid(),
                SIGKILL,
            );
        }

        throw new RuntimeException('A scripted background task failure.');
    }
}

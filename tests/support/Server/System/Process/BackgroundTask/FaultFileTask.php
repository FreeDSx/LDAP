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
use function usleep;

/**
 * A long-lived task that throws while a fault file exists and otherwise runs until stopped.
 */
final class FaultFileTask implements LongLivedRunnableInterface
{
    public const NAME = 'fault-file-task';

    private const POLL_MICROSECONDS = 50_000;

    private bool $isStopped = false;

    public function __construct(private readonly string $faultFile) {}

    public function run(): void
    {
        while (!$this->isStopped) {
            if (file_exists($this->faultFile)) {
                throw new RuntimeException('A scripted background task failure.');
            }

            usleep(self::POLL_MICROSECONDS);
        }
    }

    public function stop(): void
    {
        $this->isStopped = true;
    }
}

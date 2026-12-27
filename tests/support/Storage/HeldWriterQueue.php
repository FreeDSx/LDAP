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

namespace Tests\Support\FreeDSx\Ldap\Storage;

use Closure;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;

use function file_exists;
use function fwrite;

use const PHP_EOL;
use const STDOUT;

/**
 * Runs each write in place, first holding it while a cue file exists, for a test to act while a write is in flight.
 */
final class HeldWriterQueue implements WriterQueueInterface
{
    public const HELD_MARKER = 'A write is held.';

    private const POLL_SECONDS = 0.01;

    public function __construct(
        private readonly string $cueFile,
        private readonly SleeperInterface $sleeper,
    ) {}

    public function run(Closure $job): mixed
    {
        if (file_exists($this->cueFile)) {
            fwrite(
                STDOUT,
                self::HELD_MARKER . PHP_EOL,
            );
        }
        while (file_exists($this->cueFile)) {
            $this->sleeper->sleep(self::POLL_SECONDS);
        }

        return $job();
    }

    public function isWriter(): bool
    {
        return false;
    }

    public function drain(): void {}
}

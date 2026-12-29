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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer;

use Closure;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use Throwable;

use function array_splice;
use function count;

/**
 * Lets one task of an event loop write at a time and store everything that is queued in a single transaction.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class EventLoopWriterQueue implements WriterQueueInterface
{
    private const MAX_BATCH = 64;

    /**
     * @var list<QueuedWrite<mixed>> The first to come first.
     */
    private array $waiting = [];

    private bool $isWriting = false;

    /**
     * @param WriteScope $scope Shared with anything that routes by whether the caller is the writer.
     * @param Closure(Closure(): void): void $inOneTransaction
     */
    public function __construct(
        private readonly EventLoopTaskSpawner $tasks,
        private readonly WriteScope $scope,
        private readonly Closure $inOneTransaction,
    ) {}

    public function run(Closure $job): mixed
    {
        // Nothing else writes before the loop runs.
        if (!$this->tasks->isInTask()) {
            return $job();
        }

        $write = new QueuedWrite(
            $job,
            $this->tasks->channel(),
        );
        $this->waiting[] = $write;
        if ($this->isWriting) {
            $write->awaitWakeUp();
        }
        if (!$write->isDone()) {
            $this->writeNextBatch();
        }

        return $write->result();
    }

    public function isWriter(): bool
    {
        return $this->scope->isActive();
    }

    /**
     * Each write is carried out by a task that waits for it, and none is left behind.
     */
    public function drain(): void {}

    private function writeNextBatch(): void
    {
        $this->isWriting = true;
        $batch = array_splice(
            $this->waiting,
            0,
            self::MAX_BATCH,
        );
        $this->scope->enter();

        try {
            $this->carryOut($batch);
        } finally {
            $this->scope->leave();
            foreach ($batch as $write) {
                $write->wakeUp();
            }
            $this->handOver();
        }
    }

    /**
     * @param list<QueuedWrite<mixed>> $batch
     */
    private function carryOut(array $batch): void
    {
        if (count($batch) === 1) {
            $batch[0]->run();

            return;
        }

        try {
            ($this->inOneTransaction)(static function () use ($batch): void {
                foreach ($batch as $write) {
                    $write->run();
                }
            });
        } catch (Throwable $e) {
            // None of them is stored, whatever came of each.
            foreach ($batch as $write) {
                $write->fail($e);
            }
        }
    }

    /**
     * Whoever has waited the longest goes on with everything that is queued by then.
     */
    private function handOver(): void
    {
        $next = $this->waiting[0] ?? null;
        $this->isWriting = $next !== null;
        $next?->wakeUp();
    }
}

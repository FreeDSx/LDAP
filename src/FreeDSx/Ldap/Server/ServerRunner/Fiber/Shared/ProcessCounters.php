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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared;

use FreeDSx\Ldap\Server\System\Files\SharedFile;

use function array_chunk;
use function array_column;
use function array_filter;
use function array_key_last;
use function array_slice;
use function array_sum;
use function count;
use function is_int;
use function max;
use function min;
use function pack;
use function unpack;

/**
 * A table of numbers with a row for each process of a pool, without a lock since no row has two writers at once.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ProcessCounters
{
    private const NUMBER_FORMAT = 'P';

    private const NUMBER_BYTES = 8;

    private int $process;

    /**
     * @param non-empty-list<SharedFile> $files One for each process by its id, with the last for the pool itself.
     */
    public function __construct(private readonly array $files)
    {
        $this->process = array_key_last($files);
        $files[$this->process]->fillTo($this->size());
    }

    /**
     * Has this process count in its own row from now on, starting without connections.
     */
    public function claim(int $process): void
    {
        $this->process = $process;
        $this->clearConnections($process);
    }

    /**
     * Forgets the connections of a process that has ended.
     */
    public function clearConnections(int $process): void
    {
        $this->write(
            $process,
            Counter::HeldConnections,
            0,
        );
    }

    public function set(
        Counter $counter,
        int $number,
    ): void {
        $this->write(
            $this->process,
            $counter,
            $number,
        );
    }

    public function increment(Counter $counter): void
    {
        $this->set(
            $counter,
            ($this->column($counter)[$this->process] ?? 0) + 1,
        );
    }

    /**
     * What the counter adds up to over every process.
     */
    public function total(Counter $counter): int
    {
        return (int) array_sum($this->column($counter));
    }

    /**
     * The most that the counter is in any process.
     */
    public function highest(Counter $counter): int
    {
        return max(
            0,
            ...$this->column($counter),
        );
    }

    /**
     * How far the counter of this process is above the lowest among the first processes of the pool.
     */
    public function lead(
        Counter $counter,
        int $processes,
    ): int {
        $numbers = $this->column($counter);
        $own = $numbers[$this->process] ?? 0;

        return $own - min(
            $own,
            ...array_slice(
                $numbers,
                0,
                $processes,
            ),
        );
    }

    /**
     * @return list<int>
     */
    private function column(Counter $counter): array
    {
        $numbers = unpack(
            self::NUMBER_FORMAT . '*',
            $this->files[$this->process]->read(
                0,
                $this->size(),
            ),
        );
        $rows = array_chunk(
            array_filter(
                $numbers ?: [],
                is_int(...),
            ),
            count(Counter::cases()),
        );

        return array_column(
            $rows,
            $counter->value,
        );
    }

    private function write(
        int $process,
        Counter $counter,
        int $number,
    ): void {
        $position = $process * count(Counter::cases()) + $counter->value;

        $this->files[$this->process]->write(
            $position * self::NUMBER_BYTES,
            pack(
                self::NUMBER_FORMAT,
                $number,
            ),
        );
    }

    /**
     * @return positive-int
     */
    private function size(): int
    {
        return count($this->files) * count(Counter::cases()) * self::NUMBER_BYTES;
    }
}

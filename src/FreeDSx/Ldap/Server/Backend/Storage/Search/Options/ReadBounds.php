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

namespace FreeDSx\Ldap\Server\Backend\Storage\Search\Options;

use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\TimeLimitExceededException;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;

use function min;

/**
 * How far a list may go: when it must stop, how many candidates it may examine, and which slice it reads.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ReadBounds
{
    /**
     * @param ?float $deadline When the read must stop, or null for no time bound.
     * @param int $lookthroughLimit Candidates the read may examine, or zero for no bound.
     * @param ?PageSlice $slice Where to resume and how many candidates to hand over, or null for the whole result.
     * @param OperationSignalInterface $signal Stops the read once the client gives up on the operation it serves.
     * @param int $sizeHint The number of entries the caller can return, or zero for no hint.
     */
    public function __construct(
        public ?float $deadline = null,
        public int $lookthroughLimit = 0,
        private ?PageSlice $slice = null,
        public OperationSignalInterface $signal = new NoOperationSignal(),
        private int $sizeHint = 0,
    ) {}

    /**
     * When a read next has to look at the clock, as a microtime, or INF when it never does.
     */
    public function nextCheckAt(): float
    {
        return min(
            $this->deadline ?? INF,
            $this->signal->dueAt(),
        );
    }

    /**
     * Stops the read once the client gives up or time runs out, the client first, else says when to look again.
     *
     * @throws OperationSignalledException
     * @throws TimeLimitExceededException
     */
    public function check(float $now): float
    {
        $dueAt = $this->signal->checkpoint($now);

        if ($this->deadline !== null && $now >= $this->deadline) {
            throw new TimeLimitExceededException();
        }

        return min(
            $dueAt,
            $this->deadline ?? INF,
        );
    }

    /**
     * Allow one more match to signal overflow, leaving the rest available if access checks hide entries.
     */
    public function firstBatchSize(int $batchSize): int
    {
        if ($this->slice !== null || $this->sizeHint <= 0 || $this->sizeHint >= $batchSize) {
            return $batchSize;
        }

        return $this->sizeHint + 1;
    }

    /**
     * Candidates this read may hand over, or null when it is not bounded to a slice.
     */
    public function limit(): ?int
    {
        return $this->slice?->limit;
    }

    /**
     * One past the candidates the read may examine, enough to tell the limit was passed, or null for no limit.
     */
    public function lookthroughCeiling(): ?int
    {
        return $this->lookthroughLimit > 0
            ? $this->lookthroughLimit + 1
            : null;
    }

    /**
     * Rows worth reading at all, or null to read the whole result.
     */
    public function rowsToRead(): ?int
    {
        $ceiling = $this->lookthroughCeiling();
        $limit = $this->limit();

        if ($limit === null) {
            return $ceiling;
        }

        // One past what a slice hands over, letting it say whether more remain without the caller reading on.
        $sliceRead = $limit + 1;

        return $ceiling === null
            ? $sliceRead
            : min(
                $ceiling,
                $sliceRead,
            );
    }

    /**
     * Where to resume, or null to start from the beginning.
     */
    public function resumeAfter(): ?PageCursor
    {
        return $this->slice?->after;
    }

    /**
     * Whether a sorted read sorts a window of keys for the caller to keep and resume within.
     */
    public function keepsWindow(): bool
    {
        return $this->slice->keepsWindow ?? false;
    }
}

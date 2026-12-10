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

namespace FreeDSx\Ldap\Protocol\Queue;

use FreeDSx\Ldap\Server\System\Resources\ProcessHeap;

use function max;

/**
 * What decoding a request allocated, read around its ASN.1 decode and its build apart since its buffer is cut between.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class DecodeAllocation
{
    private bool $isMeasuring = false;

    private int $collectedAtStart = 0;

    private int $treeStart = 0;

    private int $tree = 0;

    private int $buildStart = 0;

    public function __construct(private readonly ProcessHeap $heap = new ProcessHeap()) {}

    public function treeStarted(): void
    {
        $this->isMeasuring = true;
        $this->collectedAtStart = $this->heap->collectedCycles();
        $this->treeStart = $this->heap->used();
    }

    public function treeEnded(): void
    {
        if ($this->isMeasuring) {
            $this->tree = $this->heap->used() - $this->treeStart;
        }
    }

    public function buildStarted(): void
    {
        if ($this->isMeasuring) {
            $this->buildStart = $this->heap->used();
        }
    }

    /**
     * The bytes the request holds: 0 when it was not read, and PHP_INT_MAX when a collection may have hidden part of it.
     */
    public function allocated(): int
    {
        if (!$this->isMeasuring) {
            return 0;
        }
        $this->isMeasuring = false;
        $allocated = $this->tree + $this->heap->used() - $this->buildStart;

        return $this->heap->collectedCycles() === $this->collectedAtStart
            ? max(
                0,
                $allocated,
            )
            : PHP_INT_MAX;
    }
}

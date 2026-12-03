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

namespace FreeDSx\Ldap\Server\Vlv;

use FreeDSx\Ldap\Operation\ResultCode;

use function max;
use function min;
use function round;

/**
 * A VLV target named by an offset into a list whose size the client estimates (draft-ietf-ldapext-ldapv3-vlv-09 §5).
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OffsetTarget
{
    /**
     * @param int $offset The client's offset into the list, counted from 1.
     * @param int $count The client's estimate of the list size, or 0 when it has none.
     */
    public function __construct(
        private int $offset,
        private int $count,
    ) {}

    /**
     * The list position the offset names in a list of this size, or 0 when the list is empty.
     *
     * @throws VlvRefusedException
     */
    public function positionIn(int $listSize): int
    {
        if ($this->count === 0) {
            return $this->absolutePositionIn($listSize);
        }
        if ($listSize === 0) {
            return 0;
        }
        if ($this->offset === 1 && $this->count !== 1) {
            return 1;
        }

        return min(
            $listSize,
            max(
                1,
                (int) round($listSize * $this->offset / $this->count),
            ),
        );
    }

    /**
     * Without an estimate the offset must lie inside the list, or open an empty one at 1.
     *
     * @throws VlvRefusedException
     */
    private function absolutePositionIn(int $listSize): int
    {
        if ($listSize === 0 && $this->offset === 1) {
            return 0;
        }
        if ($this->offset > $listSize) {
            throw new VlvRefusedException(
                ResultCode::OFFSET_RANGE_ERROR,
                'The VLV offset is past the end of the list.',
                $listSize,
            );
        }

        return $this->offset;
    }
}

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

use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessage;

use function in_array;
use function max;
use function min;
use function reset;

/**
 * The window a VLV request asks for, refused when its fields fall outside the ranges the draft gives them.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class VlvRequest
{
    private function __construct(
        public int $before,
        public int $after,
        public OffsetTarget|ValueTarget $target,
    ) {}

    /**
     * The request a VLV control makes over the sort keys as the client sent them, ignoring any context ID.
     *
     * @param SortKey[] $sentKeys
     * @param SortKey[] $keptKeys The sent keys left once those withheld from the identity are stripped.
     * @throws OperationException
     */
    public static function fromControl(
        VlvControl $control,
        array $sentKeys,
        array $keptKeys,
    ): self {
        self::assertCountInRange($control->getBefore());
        self::assertCountInRange($control->getAfter());
        $primaryKey = reset($sentKeys);
        if ($primaryKey === false) {
            throw new VlvRefusedException(
                ResultCode::SORT_CONTROL_MISSING,
                'A VLV search requires a sort control with at least one key.',
            );
        }

        return new self(
            $control->getBefore(),
            $control->getAfter(),
            self::targetOf(
                $control,
                $primaryKey,
                !in_array(
                    $primaryKey,
                    $keptKeys,
                    true,
                ),
            ),
        );
    }

    /**
     * The positions the window around the target holds, cut to the size limit when that is smaller (0 for none).
     */
    public function spanAround(
        int $target,
        int $listSize,
        int $sizeLimit,
    ): WindowSpan {
        $first = max(
            1,
            $target - $this->before,
        );
        $last = min(
            $listSize,
            $target + $this->after,
        );
        $isSizeLimited = $sizeLimit > 0 && $last - $first + 1 > $sizeLimit;

        return new WindowSpan(
            $first,
            $isSizeLimited ? $first + $sizeLimit - 1 : $last,
            $isSizeLimited,
        );
    }

    /**
     * The draft gives no VLV result for a before or after count outside its ASN.1 range.
     *
     * @throws OperationException
     */
    private static function assertCountInRange(int $count): void
    {
        if ($count >= 0 && $count <= LdapMessage::MAX_INT) {
            return;
        }

        throw new OperationException(
            'The VLV before and after counts must be between 0 and maxInt.',
            ResultCode::PROTOCOL_ERROR,
        );
    }

    /**
     * @throws VlvRefusedException
     */
    private static function targetOf(
        VlvControl $control,
        SortKey $primaryKey,
        bool $isConcealed,
    ): OffsetTarget|ValueTarget {
        $assertion = $control->getAssertion();
        if ($assertion !== null) {
            return new ValueTarget(
                $assertion,
                $primaryKey,
                $isConcealed,
            );
        }

        return self::offsetTarget(
            (int) $control->getOffset(),
            (int) $control->getCount(),
        );
    }

    /**
     * An offset counts from 1 and may not pass a content count the client gives (draft §6.2).
     *
     * @throws VlvRefusedException
     */
    private static function offsetTarget(
        int $offset,
        int $count,
    ): OffsetTarget {
        $isInRange = $offset >= 1
            && $offset <= LdapMessage::MAX_INT
            && $count >= 0
            && $count <= LdapMessage::MAX_INT
            && ($count === 0 || $offset <= $count);

        if (!$isInRange) {
            throw new VlvRefusedException(
                ResultCode::OFFSET_RANGE_ERROR,
                'The VLV offset or content count is out of range.',
            );
        }

        return new OffsetTarget(
            $offset,
            $count,
        );
    }
}

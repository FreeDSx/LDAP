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

use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessage;

use function max;
use function min;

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
        public OffsetTarget $target,
    ) {}

    /**
     * The request a VLV control makes, ignoring any context ID.
     *
     * @throws OperationException
     */
    public static function fromControl(VlvControl $control): self
    {
        self::assertCountInRange($control->getBefore());
        self::assertCountInRange($control->getAfter());

        if ($control->getAssertion() !== null) {
            throw new VlvRefusedException(
                ResultCode::UNWILLING_TO_PERFORM,
                'A VLV target given by value is not supported.',
            );
        }

        return new self(
            $control->getBefore(),
            $control->getAfter(),
            self::offsetTarget(
                (int) $control->getOffset(),
                (int) $control->getCount(),
            ),
        );
    }

    /**
     * The first list position the window around the target holds.
     */
    public function firstPosition(int $target): int
    {
        return max(
            1,
            $target - $this->before,
        );
    }

    /**
     * The last list position the window around the target holds.
     */
    public function lastPosition(
        int $target,
        int $listSize,
    ): int {
        return min(
            $listSize,
            $target + $this->after,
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

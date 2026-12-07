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

namespace FreeDSx\Ldap\Protocol\Queue\Budget;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;

use function count;
use function strlen;

/**
 * The entries one response collects before it is written, held against the process budget and an identity's share.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class HeldResponse
{
    /**
     * What an attribute holds beyond its description, its values and their array, once its name has been read.
     */
    private const HELD_BYTES_PER_ATTRIBUTE = 200;

    /**
     * What an entry and its DN objects hold beyond the DN strings, a second DN object included when stored apart.
     */
    private const HELD_BYTES_PER_ENTRY = 400;

    private int $bytes = 0;

    /**
     * @param int $limit the bytes the process may hold, or 0 for no limit.
     * @param int $ownBytes the bytes its own request already holds, which no retry of it gives back.
     */
    public function __construct(
        private readonly RequestBudget $budget,
        private readonly int $limit,
        private readonly BudgetShare $share,
        private readonly int $ownBytes = 0,
    ) {}

    public function __destruct()
    {
        if ($this->bytes === 0) {
            return;
        }

        $this->budget->release(
            $this->bytes,
            $this->share->key,
        );
    }

    /**
     * The bytes an entry holds, from its DN, its attributes and their values as the memory manager allocates them.
     */
    public static function estimate(Entry $entry): int
    {
        // A DN read back from storage keeps its canonical form beside it whenever the two differ.
        $bytes = 2 * HeapAllocation::ofString(strlen($entry->getDn()->toString())) + self::HELD_BYTES_PER_ENTRY;

        foreach ($entry->getAttributes() as $attribute) {
            $values = $attribute->getValues();
            $bytes += HeapAllocation::ofString(strlen($attribute->getDescription()))
                + HeapAllocation::ofPackedArray(count($values))
                + HeapAllocation::ofStrings($values)
                + self::HELD_BYTES_PER_ATTRIBUTE;
        }

        return $bytes;
    }

    /**
     * Counts the entry until the response is freed, or returns false when the process or the share has no room.
     */
    public function hold(Entry $entry): bool
    {
        if ($this->limit === 0) {
            return true;
        }
        $estimate = self::estimate($entry);

        if (!$this->budget->take($estimate, $this->limit, $this->share)) {
            return false;
        }
        $this->bytes += $estimate;

        return true;
    }

    /**
     * Refuses a response with no room for its next entry, as past the admin limit when the response could never fit.
     *
     * @throws OperationException
     */
    public function refuse(Entry $entry): never
    {
        $estimate = self::estimate($entry);

        if ($estimate > $this->share->limit) {
            throw new OperationException(
                'The entry is larger than the server can hold.',
                ResultCode::ADMIN_LIMIT_EXCEEDED,
            );
        }
        if ($this->ownBytes + $this->bytes + $estimate > $this->share->limit) {
            throw new OperationException(
                'The response is larger than the server can hold.',
                ResultCode::ADMIN_LIMIT_EXCEEDED,
            );
        }
        if ($this->budget->heldBy($this->share) + $estimate > $this->share->limit) {
            throw new OperationException(
                'The server holds as much as it allows one identity to.',
                ResultCode::BUSY,
            );
        }

        throw new OperationException(
            'The server is too busy to hold the response.',
            ResultCode::BUSY,
        );
    }
}

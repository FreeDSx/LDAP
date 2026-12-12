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

namespace FreeDSx\Ldap\Server\Backend\Write\Schema;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;

use function sprintf;
use function strlen;

/**
 * Bounds the bytes an entry holds itself, which every write of the entry decodes and encodes whole.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntrySizeLimit
{
    /**
     * Bytes each value counts beyond its length, near what holding a short value costs, making many tiny values add up.
     */
    public const VALUE_OVERHEAD_BYTES = 32;

    /**
     * Bytes each attribute counts beyond its description, near what one costs while its entry is decoded.
     */
    public const ATTRIBUTE_OVERHEAD_BYTES = 768;

    /**
     * @param int $maxBytes Zero lifts the cap.
     */
    public function __construct(
        private LinkedAttributes $linked,
        private int $maxBytes,
    ) {}

    /**
     * The bytes of the entry's attribute descriptions and values with their overheads, linked values aside.
     */
    public function sizeOf(Entry $entry): int
    {
        $size = 0;

        foreach ($entry->getAttributes() as $attribute) {
            if ($this->linked->heldApart($attribute)) {
                continue;
            }
            $size += strlen($attribute->getDescription()) + self::ATTRIBUTE_OVERHEAD_BYTES;

            foreach ($attribute->getValues() as $value) {
                $size += strlen($value) + self::VALUE_OVERHEAD_BYTES;
            }
        }

        return $size;
    }

    /**
     * Refuses a write leaving the entry past the cap and larger than before, letting one shrink an entry past it.
     *
     * @throws OperationException
     */
    public function assertWithin(
        int $sizeBefore,
        Entry $result,
        WriteContext $context,
    ): void {
        // Password policy state is recorded this way, and a refusal would silently stop counting failed binds.
        if ($this->maxBytes === 0 || $context->isBookkeeping()) {
            return;
        }
        $size = $this->sizeOf($result);

        if ($size <= $this->maxBytes || $size <= $sizeBefore) {
            return;
        }

        throw new OperationException(
            sprintf(
                'The entry would hold %d bytes, which is beyond the limit of %d.',
                $size,
                $this->maxBytes,
            ),
            ResultCode::ADMIN_LIMIT_EXCEEDED,
        );
    }
}

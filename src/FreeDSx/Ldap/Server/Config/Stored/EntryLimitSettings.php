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

namespace FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Exception\InvalidArgumentException;

use function sprintf;

/**
 * The server-wide limits on what an entry may hold, each one left out keeping its default.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class EntryLimitSettings
{
    /**
     * The lowest limit on an attribute's values other than zero.
     */
    public const MIN_ATTRIBUTE_VALUES = 16;

    /**
     * The lowest limit on a value's bytes other than zero.
     */
    public const MIN_VALUE_BYTES = 1024;

    /**
     * The lowest limit on an entry's bytes other than zero, which leaves room for the server's own entries.
     */
    public const MIN_ENTRY_BYTES = 65_536;

    /**
     * @param non-negative-int $maxAttributeValues
     * @param non-negative-int $maxValueBytes
     * @param non-negative-int $maxEntryBytes
     *
     * @throws InvalidArgumentException when a limit is neither zero nor at least the lowest it may be
     */
    public function __construct(
        private int $maxAttributeValues = 10_000,
        private int $maxValueBytes = 32_768,
        private int $maxEntryBytes = 8_388_608,
    ) {
        self::assertAccepted(
            'maxAttributeValues',
            $maxAttributeValues,
            self::MIN_ATTRIBUTE_VALUES,
        );
        self::assertAccepted(
            'maxValueBytes',
            $maxValueBytes,
            self::MIN_VALUE_BYTES,
        );
        self::assertAccepted(
            'maxEntryBytes',
            $maxEntryBytes,
            self::MIN_ENTRY_BYTES,
        );
    }

    /**
     * Values an attribute may hold when its type declares no X-MAX-VALUES, where zero means no limit.
     *
     * @return non-negative-int
     */
    public function getMaxAttributeValues(): int
    {
        return $this->maxAttributeValues;
    }

    /**
     * Bytes a value may take when its type declares no X-MAX-VALUE-BYTES, where zero means no limit.
     *
     * @return non-negative-int
     */
    public function getMaxValueBytes(): int
    {
        return $this->maxValueBytes;
    }

    /**
     * Bytes an entry's attribute descriptions and values may take together, linked values aside, where zero means no limit.
     *
     * @return non-negative-int
     */
    public function getMaxEntryBytes(): int
    {
        return $this->maxEntryBytes;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertAccepted(
        string $limit,
        int $value,
        int $minimum,
    ): void {
        if ($value === 0 || $value >= $minimum) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The entry limit "%s" must be zero, or %d or more.',
            $limit,
            $minimum,
        ));
    }
}

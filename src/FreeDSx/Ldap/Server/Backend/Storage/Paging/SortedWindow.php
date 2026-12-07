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

namespace FreeDSx\Ldap\Server\Backend\Storage\Paging;

use FreeDSx\Ldap\Protocol\Queue\Budget\HeapAllocation;

use function array_values;
use function intdiv;
use function pack;
use function strlen;
use function substr;
use function unpack;

/**
 * Consecutive keys of a sorted list, kept packed so a paged search can resume within them without sorting again.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SortedWindow
{
    private const BYTES_PER_KEY = 8;

    private function __construct(
        private int $offset,
        private string $packed,
        private bool $reachesEnd,
    ) {}

    /**
     * @param int $offset The position in the list the keys were sorted from.
     * @param list<int> $keys
     * @param bool $reachesEnd Whether nothing in the list follows the last of the keys.
     */
    public static function of(
        int $offset,
        array $keys,
        bool $reachesEnd,
    ): self {
        return new self(
            $offset,
            pack(
                'J*',
                ...$keys,
            ),
            $reachesEnd,
        );
    }

    public function count(): int
    {
        return intdiv(
            strlen($this->packed),
            self::BYTES_PER_KEY,
        );
    }

    /**
     * The keys from an index, up to the given count or else to the end of the window.
     *
     * @return list<int>
     */
    public function keysFrom(
        int $index,
        ?int $count = null,
    ): array {
        $rest = substr(
            $this->packed,
            $index * self::BYTES_PER_KEY,
            $count === null
                ? null
                : $count * self::BYTES_PER_KEY,
        );
        if ($rest === '') {
            return [];
        }
        // Unpacking 64-bit integers yields nothing else, and checking each value would triple the cost of a read.
        /** @var array<int, int>|false $keys */
        $keys = unpack(
            'J*',
            $rest,
        );

        return $keys === false
            ? []
            : array_values($keys);
    }

    /**
     * Whether nothing in the list follows the window's last key.
     */
    public function reachesEnd(): bool
    {
        return $this->reachesEnd;
    }

    /**
     * The bytes the window holds.
     */
    public function bytes(): int
    {
        return HeapAllocation::ofString(strlen($this->packed));
    }

    /**
     * Whether both hold the same keys sorted from the same position.
     */
    public function isSameAs(self $other): bool
    {
        return $this->offset === $other->offset
            && $this->packed === $other->packed;
    }
}

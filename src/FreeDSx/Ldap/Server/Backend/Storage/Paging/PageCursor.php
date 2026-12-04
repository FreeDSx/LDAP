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

/**
 * Where a list resumes from: an assigned key, which a rename cannot disturb, or a count when a sort defines the order.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PageCursor
{
    /**
     * @param int $position The key of the last entry delivered, or the count already delivered when sorted.
     * @param ?SortedWindow $window The sorted keys a sorted list resumes within, when it kept them.
     * @param int $next The index in the window of the next key to read.
     */
    private function __construct(
        public int $position,
        public ?SortedWindow $window = null,
        public int $next = 0,
    ) {}

    public static function afterEntry(int $entryKey): self
    {
        return new self($entryKey);
    }

    /**
     * @param int $delivered Entries the sorted order has already handed over.
     * @param ?SortedWindow $window The sorted keys to resume within, if kept.
     * @param int $next The index in the window of the next key to read.
     */
    public static function afterSorted(
        int $delivered,
        ?SortedWindow $window = null,
        int $next = 0,
    ): self {
        return new self(
            $delivered,
            $window,
            $next,
        );
    }

    /**
     * The same place in the list without the window it would resume within.
     */
    public function withoutWindow(): self
    {
        return new self($this->position);
    }
}

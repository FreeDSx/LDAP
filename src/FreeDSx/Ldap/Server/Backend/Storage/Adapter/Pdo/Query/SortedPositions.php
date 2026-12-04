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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query;

use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\SortedWindow;

use function array_flip;
use function is_array;
use function is_numeric;

/**
 * Where each entry of a sorted read sits: the count handed over before it and, in a kept window, its key's place.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SortedPositions
{
    /**
     * @param array<int, int> $indexByKey Each key read to its place among the keys read.
     */
    private function __construct(
        private int $deliveredBefore,
        private ?SortedWindow $window,
        private int $firstIndex,
        private array $indexByKey,
    ) {}

    public static function counting(int $deliveredBefore): self
    {
        return new self(
            $deliveredBefore,
            null,
            0,
            [],
        );
    }

    /**
     * @param list<int> $keys The keys read from the window, starting at the given index.
     */
    public static function within(
        SortedWindow $window,
        array $keys,
        int $firstIndex,
        int $deliveredBefore,
    ): self {
        return new self(
            $deliveredBefore,
            $window,
            $firstIndex,
            array_flip($keys),
        );
    }

    /**
     * The cursor after a row, the given count of rows into this read.
     */
    public function after(
        mixed $row,
        int $delivered,
    ): PageCursor {
        // An entry that changed after its key was read has left the list and takes no position in it.
        $position = $this->deliveredBefore + $delivered;
        $key = is_array($row) && is_numeric($row['entry_id'] ?? null)
            ? (int) $row['entry_id']
            : null;
        $index = $key === null
            ? null
            : $this->indexByKey[$key] ?? null;

        // A row the window does not name can only be resumed by position, as a list without a window is.
        if ($this->window === null || $index === null) {
            return PageCursor::afterSorted($position);
        }

        return PageCursor::afterSorted(
            $position,
            $this->window,
            $this->firstIndex + $index + 1,
        );
    }
}

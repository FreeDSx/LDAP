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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search;

use FreeDSx\Ldap\Search\Vlv;
use LogicException;
use Tests\Performance\FreeDSx\Ldap\Workload\HeldConnection;
use Throwable;

/**
 * A VLV view of the value search sorted by sn, read one window per op and reopened past the end of the list.
 */
final class VlvView
{
    private ?Vlv $vlv = null;

    public function __construct(
        private readonly HeldConnection $connection,
        private readonly SearchRequests $searches,
    ) {}

    /**
     * Moves the view to its next window, opening a new view past the end of the list.
     */
    public function advance(int $window): void
    {
        if ($this->vlv !== null && $this->vlv->isAtEndOfList()) {
            $this->close();
        }

        if ($this->vlv === null) {
            $this->vlv = $this->open($window);

            return;
        }

        $this->vlv->moveForward($window);
    }

    /**
     * @return int Entries in the window.
     */
    public function read(): int
    {
        if ($this->vlv === null) {
            throw new LogicException('A search-vlv op runs only on a prepared view.');
        }

        try {
            return count($this->vlv->getEntries());
        } catch (Throwable $e) {
            // Close the view so the next op opens a fresh one; re-throw so the outer handler records the outcome.
            $this->close();

            throw $e;
        }
    }

    public function close(): void
    {
        $this->vlv = null;
        $this->connection->close();
    }

    /**
     * Opens a view on a connection of its own, since a server may hold a view's sort until that connection closes.
     */
    private function open(int $window): Vlv
    {
        return $this->connection->open()->vlv(
            $this->searches->subtree($this->searches->valueFilter()),
            $this->searches->surnameSortKey(),
            $window - 1,
        );
    }
}

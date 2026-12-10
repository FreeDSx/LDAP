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

use FreeDSx\Ldap\Search\Paging;
use LogicException;
use Throwable;

/**
 * A paged search walked one page per op, restarted once the walk is exhausted.
 */
final class PagedWalk
{
    private ?Paging $paging = null;

    public function isExhausted(): bool
    {
        return $this->paging === null || !$this->paging->hasEntries();
    }

    public function start(Paging $paging): void
    {
        $this->paging = $paging;
    }

    /**
     * @return int Entries on the page.
     */
    public function nextPage(): int
    {
        if ($this->paging === null) {
            throw new LogicException('A paged walk reads a page only once started.');
        }

        try {
            return count($this->paging->getEntries());
        } catch (Throwable $e) {
            // Drop the cursor so the next op starts a fresh walk; re-throw so the outer handler records the outcome.
            $this->paging = null;

            throw $e;
        }
    }
}

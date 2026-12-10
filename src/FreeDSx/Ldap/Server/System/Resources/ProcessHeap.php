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

namespace FreeDSx\Ldap\Server\System\Resources;

use function gc_status;
use function memory_get_usage;

/**
 * What this process's memory manager holds now, and how many reference cycles it has collected so far.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ProcessHeap
{
    /**
     * The bytes the memory manager holds for this process.
     */
    public function used(): int
    {
        return memory_get_usage();
    }

    /**
     * The reference cycles collected since the process started, a count that moves when a collection frees memory.
     */
    public function collectedCycles(): int
    {
        return gc_status()['collected'];
    }
}

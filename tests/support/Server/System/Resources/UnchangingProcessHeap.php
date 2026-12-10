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

namespace Tests\Support\FreeDSx\Ldap\Server\System\Resources;

use FreeDSx\Ldap\Server\System\Resources\ProcessHeap;

/**
 * A process heap that never grows, for every request to be held at its estimate.
 */
final class UnchangingProcessHeap extends ProcessHeap
{
    public function used(): int
    {
        return 0;
    }

    public function collectedCycles(): int
    {
        return 0;
    }
}

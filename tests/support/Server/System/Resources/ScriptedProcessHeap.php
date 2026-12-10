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
use LogicException;

use function array_shift;

/**
 * A process heap that reports the readings it is given in turn, and a collection whenever it is told of one.
 */
final class ScriptedProcessHeap extends ProcessHeap
{
    private int $collected = 0;

    /**
     * @param list<int> $readings
     */
    public function __construct(private array $readings) {}

    public function collect(): void
    {
        $this->collected++;
    }

    public function used(): int
    {
        return array_shift($this->readings) ?? throw new LogicException('The heap was read more often than scripted.');
    }

    public function collectedCycles(): int
    {
        return $this->collected;
    }
}

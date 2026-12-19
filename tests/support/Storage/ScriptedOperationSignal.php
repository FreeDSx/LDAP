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

namespace Tests\Support\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;

/**
 * A signal that is due at once and stops a read after a set number of checks, once armed.
 */
final class ScriptedOperationSignal implements OperationSignalInterface
{
    private int $checks = 0;

    private bool $isArmed;

    public function __construct(
        private readonly int $stopsAfter = 0,
        bool $armed = true,
    ) {
        $this->isArmed = $armed;
    }

    public function arm(): void
    {
        $this->isArmed = true;
    }

    public function dueAt(): float
    {
        return $this->isArmed
            ? 0.0
            : INF;
    }

    public function checkpoint(float $now): float
    {
        $this->checks++;

        if ($this->checks > $this->stopsAfter) {
            throw new OperationSignalledException();
        }

        return $this->dueAt();
    }
}

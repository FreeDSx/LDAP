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

namespace Tests\Support\FreeDSx\Ldap\Server\System\Process\Child;

use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;

/**
 * Fails one chosen fork and starts every other child for real.
 */
final class FailingChildForker extends ChildForker
{
    private int $forks = 0;

    /**
     * @param int $failingFork the fork to fail, counted from 1.
     */
    public function __construct(private readonly int $failingFork)
    {
        parent::__construct();
    }

    protected function fork(): int
    {
        $this->forks++;

        return $this->forks === $this->failingFork
            ? -1
            : parent::fork();
    }
}

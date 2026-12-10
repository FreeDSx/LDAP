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

namespace FreeDSx\Ldap\Server\System\Process\Child;

use function posix_kill;

readonly class ChildProcess
{
    public function __construct(
        private int $pid,
        private ?ChildReporter $reporter = null,
    ) {}

    public function getPid(): int
    {
        return $this->pid;
    }

    public function getReporter(): ?ChildReporter
    {
        return $this->reporter;
    }

    public function signal(int $signal): void
    {
        posix_kill(
            $this->pid,
            $signal,
        );
    }
}

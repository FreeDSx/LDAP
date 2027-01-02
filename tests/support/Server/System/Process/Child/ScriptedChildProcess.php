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

use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;

use const SIGKILL;

/**
 * Stands in for a process without starting one, under a pid no process can have, and ends once killed.
 */
final class ScriptedChildProcess extends ChildProcess
{
    private const PID = 2147483646;

    public function __construct(
        ?ChildReporter $reporter,
        private ?ChildExit $exit,
    ) {
        parent::__construct(
            self::PID,
            $reporter,
        );
    }

    public function reap(): ?ChildExit
    {
        return $this->exit;
    }

    public function signal(int $signal): void
    {
        if ($signal === SIGKILL) {
            $this->end(new ChildExit(signal: SIGKILL));
        }
    }

    public function end(ChildExit $exit): void
    {
        $this->exit = $exit;
    }

    public function awaitEnd(): void {}
}

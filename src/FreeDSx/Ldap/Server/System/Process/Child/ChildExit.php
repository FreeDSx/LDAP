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

use function pcntl_wexitstatus;
use function pcntl_wifexited;
use function pcntl_wifsignaled;
use function pcntl_wtermsig;

use const SIGTERM;

/**
 * How a reaped child process ended: with an exit code, by a signal, or unknown once another wait reaped it.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ChildExit
{
    public function __construct(
        public ?int $exitCode = null,
        public ?int $signal = null,
    ) {}

    public static function fromStatus(int $status): self
    {
        if (pcntl_wifsignaled($status)) {
            return new self(signal: (int) pcntl_wtermsig($status));
        }
        if (pcntl_wifexited($status)) {
            return new self(exitCode: (int) pcntl_wexitstatus($status));
        }

        return new self();
    }

    public function isClean(): bool
    {
        return $this->exitCode === 0;
    }

    /**
     * @phpstan-assert-if-true int $this->signal
     */
    public function isFromSignal(): bool
    {
        return $this->signal !== null;
    }

    public function isFromSigTerm(): bool
    {
        return $this->signal === SIGTERM;
    }
}

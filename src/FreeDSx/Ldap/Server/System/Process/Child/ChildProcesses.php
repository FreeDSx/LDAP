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

use Countable;

use function count;

use const SIGKILL;

/**
 * The connection children a forking runner has started and not yet reaped.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ChildProcesses implements Countable
{
    /**
     * @var list<ChildProcess>
     */
    private array $children = [];

    public function add(ChildProcess $child): void
    {
        $this->children[] = $child;
    }

    public function count(): int
    {
        return count($this->children);
    }

    public function isEmpty(): bool
    {
        return $this->children === [];
    }

    /**
     * @return list<ChildProcess>
     */
    public function all(): array
    {
        return $this->children;
    }

    /**
     * Removes and returns the children that have exited, without waiting on any still running.
     *
     * @return list<ChildProcess>
     */
    public function reapExited(): array
    {
        $running = [];
        $reaped = [];

        foreach ($this->children as $child) {
            if ($child->reap() === null) {
                $running[] = $child;
            } else {
                $reaped[] = $child;
            }
        }
        $this->children = $running;

        return $reaped;
    }

    /**
     * Ends the children still running, which the next reap returns.
     */
    public function kill(): void
    {
        // One that is slow to end must not keep the others from the signal.
        foreach ($this->children as $child) {
            $child->signal(SIGKILL);
        }
        foreach ($this->children as $child) {
            $child->kill();
        }
    }

    /**
     * A fresh fork closes its copies of the other children's channels and forgets those children.
     */
    public function releaseInherited(): void
    {
        foreach ($this->children as $child) {
            $child->getReporter()?->close();
        }

        $this->children = [];
    }
}

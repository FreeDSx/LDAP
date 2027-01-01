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

namespace FreeDSx\Ldap\Server\ServerRunner\Pcntl;

use Countable;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use WeakMap;

use function count;

/**
 * The connection children a forking runner has started and not yet reaped.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ConnectionChildren implements Countable
{
    /**
     * @var list<ChildProcess>
     */
    private array $children = [];

    /**
     * @var WeakMap<ChildProcess, string> The fingerprint of the schema each child was started with or last told of.
     */
    private readonly WeakMap $schemas;

    public function __construct()
    {
        $this->schemas = new WeakMap();
    }

    public function add(
        ChildProcess $child,
        string $schema,
    ): void {
        $this->children[] = $child;
        $this->schemas[$child] = $schema;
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

    public function signal(int $signal): void
    {
        foreach ($this->children as $child) {
            $child->signal($signal);
        }
    }

    /**
     * Signals only the children not yet told of the schema given.
     */
    public function signalOutdated(
        string $schema,
        int $signal,
    ): void {
        foreach ($this->children as $child) {
            if ($this->schemas[$child] !== $schema) {
                $child->signal($signal);
                $this->schemas[$child] = $schema;
            }
        }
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
     * Asks each child to finish its work and end.
     */
    public function stop(): void
    {
        foreach ($this->children as $child) {
            $child->stop();
        }
    }

    /**
     * Ends the children still running, which the next reap returns.
     */
    public function kill(): void
    {
        // Waiting for one that is slow to end must not keep the others running.
        foreach ($this->children as $child) {
            $child->kill();
        }

        foreach ($this->children as $child) {
            $child->awaitEnd();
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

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

use function class_exists;
use function count;
use function pcntl_waitpid;

use const WNOHANG;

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

    public function __construct()
    {
        self::loadReapClasses();
    }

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
     * @return list<ReapedChild>
     */
    public function reapExited(): array
    {
        $running = [];
        $reaped = [];

        foreach ($this->children as $child) {
            $status = 0;
            $result = pcntl_waitpid(
                $child->getPid(),
                $status,
                WNOHANG,
            );

            if ($result === 0) {
                $running[] = $child;

                continue;
            }

            // A failed wait has no status to read, but the child is gone all the same.
            $reaped[] = new ReapedChild(
                $child,
                $result > 0
                    ? ChildExitCode::closeReasonFor($status)
                    : null,
            );
        }
        $this->children = $running;

        return $reaped;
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

    /**
     * Loads what reaping needs up front, guarding against no descriptor being free to load it later.
     */
    private static function loadReapClasses(): void
    {
        class_exists(ReapedChild::class);
        class_exists(ChildExitCode::class);
    }
}

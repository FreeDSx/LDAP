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

use Closure;
use FreeDSx\Ldap\Exception\ForkFailedException;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;

/**
 * Starts no process and hands the parent side a scripted child in its place.
 */
final class UnforkedChildForker extends ChildForker
{
    public int $starts = 0;

    /**
     * @var list<ScriptedChildProcess>
     */
    public array $children = [];

    /**
     * @param int $failingStarts How many of the first starts fail as a fork would.
     * @param ?ChildExit $exit How each child has already ended, or null for one that runs until killed.
     */
    public function __construct(
        private int $failingStarts = 0,
        private readonly ?ChildExit $exit = new ChildExit(),
    ) {}

    public function start(
        string $name,
        Closure $inChild,
        ?Closure $track = null,
        ?Closure $inParent = null,
        ?ChildReporter $reporter = null,
    ): ChildProcess {
        if ($this->failingStarts > 0) {
            $this->failingStarts--;

            throw new ForkFailedException('Unable to fork a child process: a scripted failure');
        }

        $this->starts++;
        $child = new ScriptedChildProcess(
            $reporter,
            $this->exit,
        );
        $this->children[] = $child;
        if ($track !== null) {
            $track($child);
        }
        $reporter?->inParent();
        if ($inParent !== null) {
            $inParent($child);
        }

        return $child;
    }
}

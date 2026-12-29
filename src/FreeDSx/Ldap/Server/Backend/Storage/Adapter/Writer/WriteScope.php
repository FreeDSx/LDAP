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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer;

use Fiber;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use Swoole\Coroutine;

use function spl_object_id;

/**
 * Tracks whether the caller is running inside the serialized writer's open transaction.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class WriteScope
{
    private const NO_TASK = -1;

    /**
     * The task that opened the outermost write, or null when none is open.
     */
    private ?int $owner = null;

    private int $depth = 0;

    public function __construct(private readonly PhpRuntime $php = new PhpRuntime()) {}

    public function enter(): void
    {
        $this->owner = $this->currentTask();
        $this->depth++;
    }

    public function leave(): void
    {
        $this->depth--;

        if ($this->depth === 0) {
            $this->owner = null;
        }
    }

    /**
     * True only on the task holding the write, to keep a concurrent reader out of its transaction.
     */
    public function isActive(): bool
    {
        return $this->depth > 0
            && $this->owner === $this->currentTask();
    }

    private function currentTask(): int
    {
        $fiber = Fiber::getCurrent();
        if ($fiber !== null) {
            return spl_object_id($fiber);
        }

        // Loaded or not, there is no coroutine under any other runner.
        return $this->php->hasExtension('swoole')
            ? Coroutine::getCid()
            : self::NO_TASK;
    }
}

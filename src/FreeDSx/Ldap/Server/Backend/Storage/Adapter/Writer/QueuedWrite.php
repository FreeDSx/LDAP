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

use Closure;
use FreeDSx\EventLoop\Channel;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use Throwable;

/**
 * A write that another task may carry out, together with what came of it.
 *
 * @internal
 *
 * @template-covariant TResult
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class QueuedWrite
{
    /**
     * @var array{TResult}|null
     */
    private ?array $produced = null;

    private ?Throwable $failure = null;

    /**
     * @param Closure(): TResult $job
     * @param Channel<mixed> $wakeUps
     */
    public function __construct(
        private readonly Closure $job,
        private readonly Channel $wakeUps,
    ) {}

    /**
     * Can run again when the transaction around it is reissued.
     */
    public function run(): void
    {
        $this->produced = null;
        $this->failure = null;

        try {
            $this->produced = [($this->job)()];
        } catch (Throwable $e) {
            $this->failure = $e;
        }
    }

    public function fail(Throwable $failure): void
    {
        $this->failure = $failure;
    }

    public function isDone(): bool
    {
        return $this->produced !== null || $this->failure !== null;
    }

    public function awaitWakeUp(): void
    {
        $this->wakeUps->pop();
    }

    public function wakeUp(): void
    {
        $this->wakeUps->push(true);
    }

    /**
     * @return TResult
     * @throws Throwable what the job threw, or why it was not stored.
     */
    public function result(): mixed
    {
        if ($this->failure !== null) {
            throw $this->failure;
        }
        if ($this->produced === null) {
            throw new StorageIoException('The write was not carried out.');
        }

        return $this->produced[0];
    }
}

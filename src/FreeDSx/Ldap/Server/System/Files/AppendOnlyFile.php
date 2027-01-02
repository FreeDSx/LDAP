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

namespace FreeDSx\Ldap\Server\System\Files;

use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use Throwable;

use function clearstatcache;
use function error_clear_last;
use function error_get_last;
use function fclose;
use function file_exists;
use function flock;
use function fopen;
use function fstat;
use function ftruncate;
use function fwrite;
use function getmypid;
use function sprintf;
use function stat;
use function strlen;

/**
 * A file appended to under an exclusive lock through a handle held per process, which follows the path after rotation.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class AppendOnlyFile
{
    /**
     * How long to wait on another process for the lock.
     */
    private const LOCK_WAIT_SECONDS = 2.0;

    /**
     * @var resource|null
     */
    private $handle = null;

    private int|false|null $handleOwner = null;

    /**
     * Set once a wait runs out, so a lock that stays held delays one append rather than every one after it.
     */
    private bool $hasGivenUp = false;

    private function __construct(
        private readonly string $path,
        private readonly SleeperInterface $sleeper,
        private readonly ClockInterface $clock,
        private readonly ExponentialBackoff $pauses = new ExponentialBackoff(
            base: 0.002,
            max: 0.005,
        ),
    ) {}

    /**
     * A clone starts over with a handle of its own rather than sharing one the original may close.
     */
    public function __clone()
    {
        $this->handle = null;
        $this->handleOwner = null;
        $this->hasGivenUp = false;
    }

    /**
     * Leaves out the handle of this process.
     *
     * @return array<array-key, mixed>
     */
    public function __serialize(): array
    {
        return (array) clone $this;
    }

    public static function fromPath(
        string $path,
        SleeperInterface $sleeper = new BlockingSleeper(),
        ClockInterface $clock = new SystemClock(),
    ): self {
        return new self(
            $path,
            $sleeper,
            $clock,
        );
    }

    /**
     * @throws FileException when the file cannot be opened, locked in time or written in full
     */
    public function append(string $data): void
    {
        try {
            $this->appendLocked(
                $this->lockedHandle(),
                $data,
            );
        } catch (Throwable $e) {
            $this->closeHandle();

            throw $e;
        }
    }

    /**
     * @return resource
     */
    private function lockedHandle()
    {
        $handle = $this->openHandle();

        if (!$this->tryLock($handle)) {
            $handle = $this->awaitLockedHandle();
        }
        $this->hasGivenUp = false;

        return $handle;
    }

    /**
     * Reopens the file on every attempt, since it may rotate or another task close it during a pause.
     *
     * @return resource
     */
    private function awaitLockedHandle()
    {
        $giveUpAt = $this->now() + self::LOCK_WAIT_SECONDS;

        for ($made = 1; !$this->hasGivenUp && $this->now() < $giveUpAt; $made++) {
            $this->sleeper->sleep($this->pauses->delayFor($made));
            $handle = $this->openHandle();

            if ($this->tryLock($handle)) {
                return $handle;
            }
        }
        $this->hasGivenUp = true;

        $this->failToLock('another process holds it');
    }

    /**
     * Takes the lock if it is free, never blocking the process on whoever holds it.
     *
     * @param resource $handle
     */
    private function tryLock($handle): bool
    {
        $isLocked = flock(
            $handle,
            LOCK_EX | LOCK_NB,
            $wouldBlock,
        );

        if (!$isLocked && $wouldBlock !== 1) {
            $this->failToLock('the lock was refused');
        }

        return $isLocked;
    }

    private function now(): float
    {
        return (float) $this->clock->now()->format('U.u');
    }

    /**
     * @param resource $handle
     */
    private function appendLocked(
        $handle,
        string $data,
    ): void {
        try {
            $this->write(
                $handle,
                $data,
            );
        } finally {
            flock(
                $handle,
                LOCK_UN,
            );
        }
    }

    /**
     * @param resource $handle
     */
    private function write(
        $handle,
        string $data,
    ): void {
        $stat = fstat($handle);

        if ($stat === false || $stat['size'] < 0) {
            $this->failToWrite();
        }

        try {
            $written = fwrite(
                $handle,
                $data,
            );

            if ($written !== strlen($data)) {
                $this->failToWrite();
            }
        } catch (Throwable $e) {
            // Drops a partial write so the next append starts where this one did.
            @ftruncate(
                $handle,
                $stat['size'],
            );

            throw $e;
        }
    }

    /**
     * The handle this process appends through, reopened once the path names a different file.
     *
     * Note: A forked process opens its own, as an inherited handle shares the parent's lock.
     *
     * @return resource
     */
    private function openHandle()
    {
        if ($this->isHandleCurrent()) {
            return $this->handle;
        }
        $this->closeHandle();

        error_clear_last();
        $handle = @fopen(
            $this->path,
            'ab',
        );

        if ($handle === false) {
            throw new FileException(sprintf(
                'Unable to open "%s" for appending: %s',
                $this->path,
                error_get_last()['message'] ?? 'unknown error',
            ));
        }
        $this->handle = $handle;
        $this->handleOwner = getmypid();

        return $handle;
    }

    /**
     * @phpstan-assert-if-true !null $this->handle
     */
    private function isHandleCurrent(): bool
    {
        return $this->handle !== null
            && $this->handleOwner === getmypid()
            && $this->holdsCurrentFile($this->handle);
    }

    /**
     * @param resource $handle
     */
    private function holdsCurrentFile($handle): bool
    {
        clearstatcache(
            true,
            $this->path,
        );

        if (!file_exists($this->path)) {
            return false;
        }
        $current = @stat($this->path);
        $held = fstat($handle);

        return $current !== false
            && $held !== false
            && $current['ino'] === $held['ino']
            && $current['dev'] === $held['dev'];
    }

    private function closeHandle(): void
    {
        if ($this->handle !== null) {
            fclose($this->handle);
        }
        $this->handle = null;
        $this->handleOwner = null;
    }

    private function failToLock(string $reason): never
    {
        throw new FileException(sprintf(
            'Unable to lock "%s" for appending: %s.',
            $this->path,
            $reason,
        ));
    }

    private function failToWrite(): never
    {
        throw new FileException(sprintf(
            'Unable to append to "%s".',
            $this->path,
        ));
    }
}

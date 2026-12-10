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

use FreeDSx\Ldap\Exception\RuntimeException;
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
     * @var resource|null
     */
    private $handle = null;

    private int|false|null $handleOwner = null;

    private function __construct(private readonly string $path) {}

    /**
     * A clone opens a handle of its own rather than sharing one the original may close.
     */
    public function __clone()
    {
        $this->handle = null;
        $this->handleOwner = null;
    }

    public static function fromPath(string $path): self
    {
        return new self($path);
    }

    /**
     * @throws RuntimeException when the file cannot be opened, locked or written in full
     */
    public function append(string $data): void
    {
        $handle = $this->openHandle();

        try {
            $this->appendLocked(
                $handle,
                $data,
            );
        } catch (Throwable $e) {
            $this->closeHandle();

            throw $e;
        }
    }

    /**
     * @param resource $handle
     */
    private function appendLocked(
        $handle,
        string $data,
    ): void {
        $locked = flock(
            $handle,
            LOCK_EX,
        );

        if (!$locked) {
            throw new RuntimeException(sprintf(
                'Unable to lock "%s" for appending.',
                $this->path,
            ));
        }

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
            throw new RuntimeException(sprintf(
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

    private function failToWrite(): never
    {
        throw new RuntimeException(sprintf(
            'Unable to append to "%s".',
            $this->path,
        ));
    }
}

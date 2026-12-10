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

use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;

use function basename;
use function clearstatcache;
use function dirname;
use function file_exists;
use function file_put_contents;
use function realpath;
use function rename;
use function sprintf;
use function tempnam;
use function unlink;

/**
 * A file replaced whole by moving a finished temporary file over it.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AtomicFile
{
    /**
     * Attempts at removing the file on Windows, which refuses to delete one another process, such as a scanner, holds.
     */
    private const WINDOWS_REMOVE_ATTEMPTS = 8;

    /**
     * Attempts at replacing the file on Windows, kept short since every replacement waits on them.
     */
    private const WINDOWS_REPLACE_ATTEMPTS = 5;

    /**
     * @param ExponentialBackoff $pauses Unjittered, since no other process competes for the file.
     */
    private function __construct(
        private string $path,
        private SleeperInterface $sleeper,
        private ExponentialBackoff $pauses = new ExponentialBackoff(
            base: 0.01,
            max: 0.32,
            jitter: 0.0,
        ),
    ) {}

    public static function fromPath(
        string $path,
        SleeperInterface $sleeper = new BlockingSleeper(),
    ): self {
        return new self(
            $path,
            $sleeper,
        );
    }

    public function path(): string
    {
        return $this->path;
    }

    /**
     * @throws FileException when the contents cannot be written beside the file or moved over it
     */
    public function replaceContents(string $contents): void
    {
        $temporaryPath = $this->createTemporaryFileBeside();
        $written = @file_put_contents(
            $temporaryPath,
            $contents,
        );

        if ($written !== false && $this->moveOver($temporaryPath)) {
            return;
        }
        @unlink($temporaryPath);

        throw new FileException(sprintf(
            'Unable to replace "%s".',
            $this->path,
        ));
    }

    /**
     * @throws FileException when the file is still there after every attempt
     */
    public function remove(): void
    {
        $removed = $this->retriedOnWindows(
            $this->isRemoved(...),
            self::WINDOWS_REMOVE_ATTEMPTS,
        );

        if (!$removed) {
            throw new FileException(sprintf(
                'Unable to remove "%s".',
                $this->path,
            ));
        }
    }

    private function moveOver(string $source): bool
    {
        return $this->retriedOnWindows(
            fn(): bool => @rename(
                $source,
                $this->path,
            ),
            self::WINDOWS_REPLACE_ATTEMPTS,
        );
    }

    /**
     * The temporary file is created exclusively, so no other user can plant it first.
     *
     * @throws FileException
     */
    private function createTemporaryFileBeside(): string
    {
        // Compared resolved, since tempnam resolves symlinks in the path it returns.
        $directory = realpath(dirname($this->path));
        $temporaryPath = $directory === false
            ? false
            : @tempnam(
                $directory,
                basename($this->path) . '.',
            );

        // An unwritable directory makes tempnam fall back to the system temp directory, where a rename may not land.
        if ($temporaryPath !== false && dirname($temporaryPath) === $directory) {
            return $temporaryPath;
        }
        if ($temporaryPath !== false) {
            @unlink($temporaryPath);
        }

        throw new FileException(sprintf(
            'Unable to write a temporary file beside "%s".',
            $this->path,
        ));
    }

    /**
     * Whether the attempt succeeded, retried with longer pauses only on Windows where another process may hold the file.
     *
     * @param callable(): bool $attempt
     */
    private function retriedOnWindows(
        callable $attempt,
        int $windowsAttempts,
    ): bool {
        $attempts = PHP_OS_FAMILY === 'Windows'
            ? $windowsAttempts
            : 1;

        for ($made = 1; !$attempt(); $made++) {
            if ($made >= $attempts) {
                return false;
            }
            $this->sleeper->sleep($this->pauses->delayFor($made));
        }

        return true;
    }

    /**
     * Whether the file is gone, deleting it first if it is still there.
     */
    private function isRemoved(): bool
    {
        @unlink($this->path);
        clearstatcache(
            true,
            $this->path,
        );

        return !file_exists($this->path);
    }
}

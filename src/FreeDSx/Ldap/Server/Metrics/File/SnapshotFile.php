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

namespace FreeDSx\Ldap\Server\Metrics\File;

use FreeDSx\Ldap\Exception\MetricsSnapshotException;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;

use function clearstatcache;
use function file_exists;
use function lstat;
use function posix_geteuid;
use function rename;
use function sprintf;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * Where a metrics snapshot is published: a file created for this run in the temp directory, or a configured path.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SnapshotFile
{
    private const PREFIX = 'freedsx-ldap-monitor-';

    /**
     * Attempts at removing the file, as Windows refuses to delete one another process, such as a virus scanner, holds.
     */
    private const REMOVE_ATTEMPTS = 8;

    /**
     * Attempts at replacing the file on Windows, kept short since every publish waits on them and the next one retries.
     */
    private const WINDOWS_REPLACE_ATTEMPTS = 5;

    /**
     * @param ExponentialBackoff $pauses Unjittered, since no other process competes for the file.
     */
    private function __construct(
        private ?string $path,
        private readonly ?int $owner,
        private readonly SleeperInterface $sleeper,
        private readonly ExponentialBackoff $pauses = new ExponentialBackoff(
            base: 0.01,
            max: 0.32,
            jitter: 0.0,
        ),
    ) {}

    /**
     * The file is created exclusively by {@see prepare()}.
     */
    public static function inTempDirectory(SleeperInterface $sleeper = new BlockingSleeper()): self
    {
        return new self(
            null,
            null,
            $sleeper,
        );
    }

    /**
     * @param ?int $owner The user an existing file must belong to; null for the effective user, where there is one.
     */
    public static function at(
        string $path,
        ?int $owner = null,
        SleeperInterface $sleeper = new BlockingSleeper(),
    ): self {
        return new self(
            $path,
            $owner,
            $sleeper,
        );
    }

    /**
     * @throws MetricsSnapshotException when a temp directory file has not been created yet.
     */
    public function path(): string
    {
        return $this->path ?? throw new MetricsSnapshotException('The metrics snapshot file has not been created.');
    }

    /**
     * Readies the location before anything is published to or read from it.
     *
     * @throws MetricsSnapshotException
     */
    public function prepare(): void
    {
        if ($this->path === null) {
            $this->path = $this->createInTempDirectory();

            return;
        }

        $this->assertNotOwnedByAnotherUser($this->path);
    }

    public function remove(): void
    {
        $path = $this->path;
        if ($path === null) {
            return;
        }

        $this->retried(
            static fn(): bool => self::isRemoved($path),
            self::REMOVE_ATTEMPTS,
        );
    }

    /**
     * Moves the source over the file, retried on Windows since it refuses to replace one another process holds open.
     *
     * @throws MetricsSnapshotException when a temp directory file has not been created yet.
     */
    public function replaceWith(string $source): bool
    {
        $path = $this->path();

        return $this->retried(
            static fn(): bool => @rename(
                $source,
                $path,
            ),
            PHP_OS_FAMILY === 'Windows'
                ? self::WINDOWS_REPLACE_ATTEMPTS
                : 1,
        );
    }

    /**
     * Whether the attempt succeeded within the attempts allowed, pausing longer after each failure.
     *
     * @param callable(): bool $attempt
     */
    private function retried(
        callable $attempt,
        int $attempts,
    ): bool {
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
    private static function isRemoved(string $path): bool
    {
        @unlink($path);
        clearstatcache(
            true,
            $path,
        );

        return !file_exists($path);
    }

    /**
     * @throws MetricsSnapshotException
     */
    private function createInTempDirectory(): string
    {
        $path = @tempnam(
            sys_get_temp_dir(),
            self::PREFIX,
        );

        if ($path === false) {
            throw new MetricsSnapshotException('The metrics snapshot file could not be created in the temp directory.');
        }

        return $path;
    }

    /**
     * A file another user owns cannot be replaced in a sticky directory.
     *
     * @throws MetricsSnapshotException
     */
    private function assertNotOwnedByAnotherUser(string $path): void
    {
        $stat = @lstat($path);
        $owner = $this->owner ?? self::effectiveUser();

        if ($stat === false || $owner === null || $stat['uid'] === $owner) {
            return;
        }

        throw new MetricsSnapshotException(sprintf(
            'The metrics snapshot at "%s" belongs to another user.',
            $path,
        ));
    }

    /**
     * The effective user, or null on Windows, where a file's uid says nothing about who owns it.
     */
    private static function effectiveUser(): ?int
    {
        return PHP_OS_FAMILY === 'Windows'
            ? null
            : posix_geteuid();
    }
}

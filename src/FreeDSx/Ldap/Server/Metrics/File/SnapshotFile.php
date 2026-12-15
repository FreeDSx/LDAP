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
use FreeDSx\Ldap\Server\System\Files\AtomicFile;
use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Server\System\Files\TemporaryFile;

use function lstat;
use function posix_geteuid;
use function sprintf;
use function sys_get_temp_dir;

/**
 * Where a metrics snapshot is published: a file created for this run in the temp directory, or a configured path.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SnapshotFile
{
    private const PREFIX = 'freedsx-ldap-monitor-';

    private function __construct(
        private ?string $path,
        private readonly ?int $owner,
        private readonly SleeperInterface $sleeper,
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
        if ($this->path === null) {
            return;
        }

        try {
            $this->atomicFile($this->path)->remove();
        } catch (FileException) {
            // Removal is best effort, as nothing waits on the snapshot being gone.
        }
    }

    /**
     * @throws MetricsSnapshotException when a temp directory file has not been created yet.
     * @throws FileException when the contents cannot be written beside the file or moved over it.
     */
    public function replaceContents(string $contents): void
    {
        $this->atomicFile($this->path())->replaceContents($contents);
    }

    private function atomicFile(string $path): AtomicFile
    {
        return AtomicFile::fromPath(
            $path,
            $this->sleeper,
        );
    }

    /**
     * @throws MetricsSnapshotException
     */
    private function createInTempDirectory(): string
    {
        try {
            return TemporaryFile::createIn(
                sys_get_temp_dir(),
                self::PREFIX,
            );
        } catch (FileException $e) {
            throw new MetricsSnapshotException(
                'The metrics snapshot file could not be created in the temp directory.',
                previous: $e,
            );
        }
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

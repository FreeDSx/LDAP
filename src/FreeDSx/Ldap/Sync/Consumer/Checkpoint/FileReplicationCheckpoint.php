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

namespace FreeDSx\Ldap\Sync\Consumer\Checkpoint;

use FreeDSx\Ldap\Server\System\Files\AtomicFile;
use FreeDSx\Ldap\Server\System\Files\FileException;

use function dirname;
use function file_get_contents;
use function is_dir;
use function is_file;
use function is_readable;
use function is_writable;
use function sprintf;

/**
 * Stores the sync cookie in a file, replaced atomically via a temp file and rename.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class FileReplicationCheckpoint implements ReplicationCheckpointInterface
{
    public function __construct(private AtomicFile $file) {}

    public function read(): ?string
    {
        $path = $this->file->path();
        if (!is_file($path)) {
            return null;
        }

        $cookie = @file_get_contents($path);

        if ($cookie === false) {
            throw new FileException(sprintf(
                'Unable to read the replication checkpoint at "%s".',
                $path,
            ));
        }

        return $cookie;
    }

    public function write(string $cookie): void
    {
        $this->file->replaceContents($cookie);
    }

    public function clear(): void
    {
        $this->file->remove();
    }

    /**
     * Fails now when the checkpoint could not be read or replaced, rather than at the first sync that saves a cookie.
     *
     * @throws FileException
     */
    public function assertUsable(): void
    {
        $path = $this->file->path();
        $directory = dirname($path);

        // A replace writes a temporary file beside the checkpoint and renames it over the old one.
        if (!is_dir($directory) || !is_writable($directory)) {
            throw new FileException(sprintf(
                'The directory of the replication checkpoint at "%s" is missing or not writable.',
                $path,
            ));
        }

        if (is_dir($path)) {
            throw new FileException(sprintf(
                'The replication checkpoint at "%s" is a directory.',
                $path,
            ));
        }

        if (is_file($path) && !is_readable($path)) {
            throw new FileException(sprintf(
                'Unable to read the replication checkpoint at "%s".',
                $path,
            ));
        }
    }
}

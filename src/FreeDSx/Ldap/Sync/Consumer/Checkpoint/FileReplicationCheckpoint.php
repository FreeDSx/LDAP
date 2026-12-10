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

use function file_get_contents;
use function is_file;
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
}

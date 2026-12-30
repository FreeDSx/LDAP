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

use function count;
use function fopen;
use function fread;
use function fseek;
use function fwrite;
use function sprintf;
use function stream_set_read_buffer;
use function stream_set_write_buffer;
use function strlen;
use function sys_get_temp_dir;
use function unlink;

/**
 * One process's handle on a file it shares with the processes it was forked with.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SharedFile
{
    private const PREFIX = 'freedsx_shared_';

    /**
     * @param resource $handle
     */
    private function __construct(private $handle) {}

    /**
     * Opens a new file once for each process since a handle they share would have one position for all.
     *
     * @return non-empty-list<self>
     * @throws FileException
     */
    public static function openForEach(int $processes): array
    {
        $path = TemporaryFile::createIn(
            sys_get_temp_dir(),
            self::PREFIX,
        );

        try {
            $files = [self::open($path)];
            while (count($files) < $processes) {
                $files[] = self::open($path);
            }
        } finally {
            // An open file stays usable without its name, and nothing is left behind after a crash.
            @unlink($path);
        }

        return $files;
    }

    /**
     * @param positive-int $length
     * @throws FileException
     */
    public function read(
        int $offset,
        int $length,
    ): string {
        fseek(
            $this->handle,
            $offset,
        );
        $bytes = (string) fread(
            $this->handle,
            $length,
        );
        if (strlen($bytes) !== $length) {
            throw new FileException('Unable to read a file shared between processes.');
        }

        return $bytes;
    }

    /**
     * @throws FileException
     */
    public function write(
        int $offset,
        string $bytes,
    ): void {
        fseek(
            $this->handle,
            $offset,
        );
        if (fwrite($this->handle, $bytes) !== strlen($bytes)) {
            throw new FileException('Unable to write a file shared between processes.');
        }
    }

    /**
     * @throws FileException
     */
    private static function open(string $path): self
    {
        $handle = @fopen(
            $path,
            'r+b',
        );
        if ($handle === false) {
            throw new FileException(sprintf(
                'Unable to open "%s" to share it between processes.',
                $path,
            ));
        }
        // A buffer would hide what the other processes wrote since.
        stream_set_read_buffer(
            $handle,
            0,
        );
        stream_set_write_buffer(
            $handle,
            0,
        );

        return new self($handle);
    }
}

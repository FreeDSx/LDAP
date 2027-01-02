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
use function flock;
use function fopen;
use function fread;
use function fseek;
use function fstat;
use function fwrite;
use function sprintf;
use function str_repeat;
use function stream_get_meta_data;
use function stream_set_read_buffer;
use function stream_set_write_buffer;
use function strlen;
use function sys_get_temp_dir;
use function tmpfile;
use function unlink;

use const LOCK_EX;
use const LOCK_NB;
use const LOCK_UN;

/**
 * One process's handle on a file it shares with other processes.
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
     * Opens a new file once for each process to fork since a handle they share would have one position for all.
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
     * Creates a file that other processes open by its path and that is deleted when this process closes it.
     *
     * @throws FileException
     */
    public static function create(): self
    {
        $handle = @tmpfile();
        if ($handle === false) {
            throw new FileException(sprintf(
                'Unable to create a file to share between processes in "%s".',
                sys_get_temp_dir(),
            ));
        }

        return new self(self::unbuffered($handle));
    }

    /**
     * @throws FileException
     */
    public static function open(string $path): self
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

        return new self(self::unbuffered($handle));
    }

    public function path(): string
    {
        return stream_get_meta_data($this->handle)['uri'] ?? '';
    }

    /**
     * On Windows the lock also keeps other processes from reading and writing the file.
     *
     * @return bool false when another process holds it
     */
    public function tryLock(): bool
    {
        return flock(
            $this->handle,
            LOCK_EX | LOCK_NB,
        );
    }

    public function unlock(): void
    {
        flock(
            $this->handle,
            LOCK_UN,
        );
    }

    /**
     * Makes the file at least this long with zeros, and keeps what it holds.
     *
     * @throws FileException
     */
    public function fillTo(int $length): void
    {
        $size = fstat($this->handle)['size']
            ?? throw new FileException('Unable to read the size of a file shared between processes.');
        if ($size >= $length) {
            return;
        }

        $this->write(
            $size,
            str_repeat(
                "\0",
                $length - $size,
            ),
        );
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
     * @param resource $handle
     * @return resource
     */
    private static function unbuffered($handle)
    {
        // A buffer would hide what the other processes wrote since.
        stream_set_read_buffer(
            $handle,
            0,
        );
        stream_set_write_buffer(
            $handle,
            0,
        );

        return $handle;
    }
}

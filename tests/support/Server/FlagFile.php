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

namespace Tests\Support\FreeDSx\Ldap\Server;

use FreeDSx\Ldap\Exception\RuntimeException;

use function file_exists;
use function file_put_contents;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;

/**
 * A file of its own that steers a running test server, by what it holds or by being there at all.
 */
final readonly class FlagFile
{
    private function __construct(public string $path) {}

    public static function create(string $content = ''): self
    {
        $flagFile = self::absent();
        $flagFile->write($content);

        return $flagFile;
    }

    /**
     * Names the file without making it, for a server that acts once it appears.
     */
    public static function absent(): self
    {
        return new self(sys_get_temp_dir() . '/freedsx_flag_' . uniqid(
            '',
            true,
        ));
    }

    public function write(string $content): void
    {
        $written = file_put_contents(
            $this->path,
            $content,
        );

        if ($written === false) {
            throw new RuntimeException('Could not write the flag file.');
        }
    }

    public function remove(): void
    {
        if (file_exists($this->path)) {
            unlink($this->path);
        }
    }
}

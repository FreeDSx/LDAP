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

use Generator;

use function fgets;
use function fopen;
use function fwrite;
use function rewind;
use function strlen;
use function substr;

/**
 * Lines to read back later, kept in a temporary file once they outgrow a little memory.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class TemporaryLines
{
    private int $count = 0;

    /**
     * @param resource $handle
     */
    private function __construct(private $handle) {}

    /**
     * @throws FileException
     */
    public static function create(): self
    {
        $handle = @fopen(
            'php://temp',
            'w+b',
        );
        if ($handle === false) {
            throw new FileException('Unable to open a temporary file.');
        }

        return new self($handle);
    }

    /**
     * @param string $line Without a line break.
     * @throws FileException
     */
    public function append(string $line): void
    {
        $line .= "\n";
        if (@fwrite($this->handle, $line) !== strlen($line)) {
            throw new FileException('Unable to write to a temporary file.');
        }
        $this->count++;
    }

    /**
     * @return Generator<int, string>
     * @throws FileException
     */
    public function read(): Generator
    {
        rewind($this->handle);
        $read = 0;

        while (($line = fgets($this->handle)) !== false) {
            $read++;

            yield substr(
                $line,
                0,
                -1,
            );
        }

        // A failed read looks like the end of the file.
        if ($read !== $this->count) {
            throw new FileException('Unable to read a temporary file.');
        }
    }
}

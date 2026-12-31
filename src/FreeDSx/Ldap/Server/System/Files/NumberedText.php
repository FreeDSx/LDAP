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

use function crc32;
use function pack;
use function strlen;
use function substr;
use function unpack;

/**
 * A text whose bytes show how new it is and whether all of it was written.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NumberedText
{
    private const NUMBER_FORMAT = 'P';

    private const HEADER_FORMAT = 'Pnumber/Vlength/Vchecksum';

    private const HEADER_BYTES = 16;

    public function __construct(
        public int $number = 0,
        public string $text = '',
    ) {}

    /**
     * Reads the text at the start of the bytes, or an empty one numbered zero when it is not whole.
     */
    public static function fromBytes(string $bytes): self
    {
        /** @var array{number: int, length: int, checksum: int} $header */
        $header = unpack(
            self::HEADER_FORMAT,
            $bytes,
        );
        $text = new self(
            $header['number'],
            substr(
                $bytes,
                self::HEADER_BYTES,
                $header['length'],
            ),
        );

        return $text->checksum() === $header['checksum']
            ? $text
            : new self();
    }

    public function toBytes(): string
    {
        return pack(
            self::NUMBER_FORMAT . 'VV',
            $this->number,
            strlen($this->text),
            $this->checksum(),
        ) . $this->text;
    }

    private function checksum(): int
    {
        return crc32(pack(
            self::NUMBER_FORMAT,
            $this->number,
        ) . $this->text);
    }
}

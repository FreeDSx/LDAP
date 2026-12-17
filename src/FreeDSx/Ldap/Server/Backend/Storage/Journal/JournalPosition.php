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

namespace FreeDSx\Ldap\Server\Backend\Storage\Journal;

use FreeDSx\Ldap\Server\Utility\Uuid;

/**
 * A seq and the random token its record was stamped with, which tells a reissued seq from the one first given out.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class JournalPosition
{
    public function __construct(
        public int $seq,
        public string $token,
    ) {}

    /**
     * Where a journal starts, before anything is appended.
     */
    public static function start(): self
    {
        return new self(
            0,
            '',
        );
    }

    /**
     * A token for a newly stamped record.
     */
    public static function newToken(): string
    {
        return Uuid::v4();
    }

    public function equals(self $other): bool
    {
        return $this->seq === $other->seq
            && hash_equals(
                $this->token,
                $other->token,
            );
    }
}

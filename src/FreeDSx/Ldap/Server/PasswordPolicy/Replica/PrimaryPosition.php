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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Replica;

use FreeDSx\Ldap\Exception\MalformedSyncCookieException;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;

/**
 * A point in a primary's change journal, named by the journal's origin and generation.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PrimaryPosition
{
    public function __construct(
        public string $origin,
        public string $generation,
        public int $seq,
    ) {}

    /**
     * The position a sync cookie stands at, or null for a cookie this server did not issue.
     */
    public static function fromCookie(?string $cookie): ?self
    {
        if ($cookie === null || $cookie === '') {
            return null;
        }

        try {
            $decoded = SyncCookie::decode($cookie);
        } catch (MalformedSyncCookieException) {
            return null;
        }

        return new self(
            (string) $decoded->origin,
            $decoded->generation,
            $decoded->seq,
        );
    }

    /**
     * Seqs only compare within one journal, as a rebuilt primary reissues the same numbers.
     */
    public function isFromSameJournalAs(self $other): bool
    {
        return $this->origin === $other->origin
            && $this->generation === $other->generation;
    }
}

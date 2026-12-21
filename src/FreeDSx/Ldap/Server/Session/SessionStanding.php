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

namespace FreeDSx\Ldap\Server\Session;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Logging\SessionEndedReason;

/**
 * Whether a session's identity still stands as it bound, moved with its entry, or can no longer be used.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SessionStanding
{
    private function __construct(
        public ?Dn $movedTo = null,
        public ?SessionEndedReason $endedBy = null,
        public bool $isRevoked = false,
    ) {}

    public static function current(): self
    {
        return new self();
    }

    public static function moved(Dn $dn): self
    {
        return new self(movedTo: $dn);
    }

    public static function ended(SessionEndedReason $reason): self
    {
        return new self(endedBy: $reason);
    }

    /**
     * A node's session, which its own refusal ends rather than any account state.
     */
    public static function revoked(): self
    {
        return new self(isRevoked: true);
    }
}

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

use FreeDSx\Ldap\Entry\Dn;

/**
 * A subject's replica-local password-policy state plus its forward watermark (current vs last-forwarded sequence).
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ReplicaForwardState
{
    /**
     * @param string $uuid The subject's lowercased entryUUID.
     * @param Dn $dn Where the subject lives now.
     * @param ?PrimaryPosition $acknowledged Where the primary's journal stood once it took in the last forward.
     */
    public function __construct(
        public string $uuid,
        public Dn $dn,
        public ReplicaPasswordState $state,
        public int $sequence,
        public int $forwarded = 0,
        public ?PrimaryPosition $acknowledged = null,
    ) {}

    public static function initial(
        string $uuid,
        Dn $dn,
    ): self {
        return new self(
            $uuid,
            $dn,
            ReplicaPasswordState::empty(),
            0,
        );
    }

    public function applied(ReplicaPasswordState $state): self
    {
        return new self(
            $this->uuid,
            $this->dn,
            $state,
            $this->sequence + 1,
            $this->forwarded,
            $this->acknowledged,
        );
    }

    /**
     * Emptied with nothing left to forward and nothing acknowledged, keeping the sequence so a later write still numbers past it.
     */
    public function discarded(): self
    {
        return new self(
            $this->uuid,
            $this->dn,
            ReplicaPasswordState::empty(),
            $this->sequence,
            $this->sequence,
        );
    }
}

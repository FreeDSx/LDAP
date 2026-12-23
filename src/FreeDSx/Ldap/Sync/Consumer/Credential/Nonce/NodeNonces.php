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

namespace FreeDSx\Ldap\Sync\Consumer\Credential\Nonce;

use SensitiveParameter;

/**
 * What a replica's own passwords are derived from: the one in use, and the one it is changing to.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeNonces
{
    /**
     * @param ?string $current Null while the replica still binds with its configured password.
     * @param ?string $pending Null while no change is under way.
     */
    public function __construct(
        #[SensitiveParameter]
        public ?string $current = null,
        #[SensitiveParameter]
        public ?string $pending = null,
    ) {}

    public function equals(self $other): bool
    {
        return $this->current === $other->current
            && $this->pending === $other->pending;
    }
}

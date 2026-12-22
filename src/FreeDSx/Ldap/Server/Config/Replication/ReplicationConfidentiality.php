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

namespace FreeDSx\Ldap\Server\Config\Replication;

use FreeDSx\Ldap\Server\Config\ConnectionProtection;

/**
 * Whether a connection may carry replicated content or a node secret under the provider's confidentiality switch.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplicationConfidentiality
{
    /**
     * @param bool $required Whether the provider requires a protected connection for replication.
     */
    public function __construct(
        private ConnectionProtection $protection,
        private bool $required,
    ) {}

    public function isSatisfied(): bool
    {
        return !$this->required
            || $this->protection->isProtected();
    }

    /**
     * Whether the connection is protected, even when the provider does not require it.
     */
    public function isProtected(): bool
    {
        return $this->protection->isProtected();
    }
}

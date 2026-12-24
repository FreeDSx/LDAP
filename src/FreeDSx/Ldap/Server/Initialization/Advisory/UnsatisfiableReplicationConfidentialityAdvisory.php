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

namespace FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConfigRefusesCredentialsReason;

/**
 * A provider requiring a confidential connection for replication that no listener can give refuses every node secret.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class UnsatisfiableReplicationConfidentialityAdvisory implements AdvisoryInterface
{
    public function __construct(
        private bool $required,
        private ListenerProtection $protection,
    ) {}

    public function warnings(): array
    {
        if (!$this->required || $this->protection->canProtectConnections()) {
            return [];
        }

        return [
            InitializationWarning::refusesCredentials(
                ConfigRefusesCredentialsReason::ReplicationConfidentialityUnsatisfiable,
            ),
        ];
    }
}

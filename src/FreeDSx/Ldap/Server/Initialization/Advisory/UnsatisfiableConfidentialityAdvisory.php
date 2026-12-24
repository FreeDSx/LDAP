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

use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConfigRefusesCredentialsReason;

/**
 * A confidentiality requirement no connection can satisfy refuses every credential bind, the manager's included.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class UnsatisfiableConfidentialityAdvisory implements AdvisoryInterface
{
    public function __construct(
        private ConfidentialityRequirement $requirement,
        private ListenerProtection $protection,
    ) {}

    public function warnings(): array
    {
        if ($this->requirement === ConfidentialityRequirement::None || $this->protection->canProtectConnections()) {
            return [];
        }

        return [
            InitializationWarning::refusesCredentials(ConfigRefusesCredentialsReason::ConfidentialityUnsatisfiable),
        ];
    }
}

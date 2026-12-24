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

use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConfigRefusesCredentialsReason;

/**
 * Warns that a scheme hashing below the minimum cost has a manager or node password given in the clear refused.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CredentialHashFloorAdvisory implements AdvisoryInterface
{
    public function __construct(
        private PasswordStorage $storage,
        private CredentialHashFloor $floor,
    ) {}

    public function warnings(): array
    {
        if ($this->floor->admitsStorage($this->storage)) {
            return [];
        }

        return [InitializationWarning::refusesCredentials(ConfigRefusesCredentialsReason::HashBelowFloor)];
    }
}

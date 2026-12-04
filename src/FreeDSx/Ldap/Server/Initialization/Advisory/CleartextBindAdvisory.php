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
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\ServerOptions;

/**
 * A plaintext TCP listener that does not require confidentiality lets a credential bind cross the wire in the clear.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CleartextBindAdvisory implements AdvisoryInterface
{
    public function __construct(private ServerOptions $options) {}

    public function warnings(): array
    {
        if ($this->options->getRequireConfidentiality() !== ConfidentialityRequirement::None) {
            return [];
        }

        $network = $this->options->getNetworkConfig();
        if ($network->isUnixSocket() || $network->isUseSsl()) {
            return [];
        }

        return [InitializationWarning::cleartextBindsAllowed()];
    }
}

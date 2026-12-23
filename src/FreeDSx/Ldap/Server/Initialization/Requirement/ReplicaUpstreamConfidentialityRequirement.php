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

namespace FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\UpstreamProtection;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;

/**
 * A replica that requires a confidential upstream encrypts its connection to the primary and verifies its certificate.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplicaUpstreamConfidentialityRequirement implements RequirementInterface
{
    public function __construct(
        private ConsumerConfig $config,
        private UpstreamProtection $protection,
    ) {}

    public function assertMet(): void
    {
        if (!$this->config->getRequireUpstreamConfidentiality()) {
            return;
        }

        if (!$this->protection->isEncrypted()) {
            throw new RuntimeException(
                'The primary connection is not encrypted. Set useSsl on the primary options or useStartTls on the '
                . 'consumer, or unset requireUpstreamConfidentiality.',
            );
        }
        if (!$this->protection->isPrimaryVerified()) {
            throw new RuntimeException(
                'The primary certificate is not verified. Validate it, setting sslCaCert on the primary options for a '
                . 'self-signed primary, or unset requireUpstreamConfidentiality.',
            );
        }
    }
}

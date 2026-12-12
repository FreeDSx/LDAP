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

use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\ServerOptions;

/**
 * The replication settings every node of a topology adopts from its stored cn=replication entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplicationSettings
{
    public function __construct(
        public bool $requireConfidentiality = ProviderConfig::DEFAULT_REQUIRE_CONFIDENTIALITY,
        public float $pollInterval = ProviderConfig::DEFAULT_POLL_INTERVAL,
        public float $forwardInterval = ConsumerConfig::DEFAULT_FORWARD_INTERVAL,
        public RetentionPolicy $retention = new RetentionPolicy(),
    ) {}

    /**
     * The settings the options configure, each unconfigured one at its default.
     */
    public static function ofOptions(ServerOptions $options): self
    {
        $provider = $options->getReplicationConfig()->getProvider();

        return new self(
            requireConfidentiality: $provider?->isRequireConfidentiality()
                ?? ProviderConfig::DEFAULT_REQUIRE_CONFIDENTIALITY,
            pollInterval: $provider?->getPollInterval() ?? ProviderConfig::DEFAULT_POLL_INTERVAL,
            forwardInterval: $options->getConsumerConfig()?->getForwardInterval()
                ?? ConsumerConfig::DEFAULT_FORWARD_INTERVAL,
            retention: $options->getChangeJournalConfig()->retention ?? new RetentionPolicy(),
        );
    }
}

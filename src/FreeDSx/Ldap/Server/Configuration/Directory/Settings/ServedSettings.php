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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\ServerOptions;

/**
 * The settings connections are served under, each group from its stored entry or as configured where none is stored.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServedSettings
{
    /**
     * @param ?SharedConfigAdoption $adoption How a replica adopted the shared configuration, null when it never did.
     */
    public function __construct(
        public AuthSettings $auth = new AuthSettings(),
        public PasswordSettings $passwords = new PasswordSettings(),
        public SearchLimitSettings $searchLimits = new SearchLimitSettings(),
        public ReplicationSettings $replication = new ReplicationSettings(),
        public ?SharedConfigAdoption $adoption = null,
    ) {}

    /**
     * The settings as configured, before any the directory stores.
     */
    public static function ofOptions(ServerOptions $options): self
    {
        $passwords = $options->getPasswordConfig();

        return new self(
            auth: new AuthSettings(
                $options->isRequireAuthentication(),
                $options->isAllowAnonymous(),
                $options->getRequireConfidentiality(),
            ),
            passwords: new PasswordSettings(
                allowPreHashedPasswords: $passwords->isAllowPreHashedPasswords(),
                reportAccountLock: $passwords->isReportAccountLock(),
                maxPasswordValues: $passwords->getMaxPasswordValues(),
                lastSuccessPrecision: $passwords->getLastSuccessPrecision(),
            ),
            searchLimits: self::searchLimitsOf($options),
            replication: self::replicationOf($options),
        );
    }

    /**
     * These settings with each one given in place of its own.
     */
    public function with(
        ?AuthSettings $auth = null,
        ?PasswordSettings $passwords = null,
        ?SearchLimitSettings $searchLimits = null,
        ?ReplicationSettings $replication = null,
        ?SharedConfigAdoption $adoption = null,
    ): self {
        return new self(
            $auth ?? $this->auth,
            $passwords ?? $this->passwords,
            $searchLimits ?? $this->searchLimits,
            $replication ?? $this->replication,
            $adoption ?? $this->adoption,
        );
    }

    private static function searchLimitsOf(ServerOptions $options): SearchLimitSettings
    {
        $limits = $options->getSearchLimitsConfig();

        return new SearchLimitSettings(
            maxSearchSize: $limits->getMaxSearchSize(),
            maxSearchTimeLimit: $limits->getMaxSearchTimeLimit(),
            maxSearchPageSize: $limits->getMaxSearchPageSize(),
            maxSearchLookthrough: $limits->getMaxSearchLookthrough(),
            maxSearchPagedLookthrough: $limits->getMaxSearchPagedLookthrough(),
            maxSearchVlvLookthrough: $limits->getMaxSearchVlvLookthrough(),
            maxPagingSessions: $limits->getMaxPagingSessions(),
            maxLinkedValues: $limits->getMaxLinkedValues(),
        );
    }

    /**
     * A setting of a role the server does not play keeps its default.
     */
    private static function replicationOf(ServerOptions $options): ReplicationSettings
    {
        $defaults = new ReplicationSettings();
        $provider = $options->getReplicationConfig()->getProvider();

        return new ReplicationSettings(
            requireConfidentiality: $provider?->isRequireConfidentiality() ?? $defaults->isRequireConfidentiality(),
            pollInterval: $provider?->getPollInterval() ?? $defaults->getPollInterval(),
            forwardInterval: $options->getConsumerConfig()?->getForwardInterval() ?? $defaults->getForwardInterval(),
            retention: $options->getChangeJournalConfig()->retention ?? $defaults->getRetention(),
        );
    }
}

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

use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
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
        public EntryLimitSettings $entryLimits = new EntryLimitSettings(),
        public ReplicationSettings $replication = new ReplicationSettings(),
        public AccessSettings $access = new AccessSettings(),
        public ?SharedConfigAdoption $adoption = null,
    ) {}

    /**
     * The settings as configured, before any the directory stores.
     */
    public static function ofOptions(ServerOptions $options): self
    {
        $initial = $options->getInitialSettings();

        return new self(
            $initial->getAuth(),
            $initial->getPasswords(),
            $initial->getSearchLimits(),
            $initial->getEntryLimits(),
            $initial->getReplication(),
            $initial->getAccess(),
        );
    }

    /**
     * These settings with each one given in place of its own.
     */
    public function with(
        ?AuthSettings $auth = null,
        ?PasswordSettings $passwords = null,
        ?SearchLimitSettings $searchLimits = null,
        ?EntryLimitSettings $entryLimits = null,
        ?ReplicationSettings $replication = null,
        ?AccessSettings $access = null,
        ?SharedConfigAdoption $adoption = null,
    ): self {
        return new self(
            $auth ?? $this->auth,
            $passwords ?? $this->passwords,
            $searchLimits ?? $this->searchLimits,
            $entryLimits ?? $this->entryLimits,
            $replication ?? $this->replication,
            $access ?? $this->access,
            $adoption ?? $this->adoption,
        );
    }
}

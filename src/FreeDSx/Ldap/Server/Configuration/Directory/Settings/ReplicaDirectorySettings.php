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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Config\Stored\Limit\StoredSearchLimitRule;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\ReadAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\StoredLimitRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\ServedSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Logging\SharedConfigNotAdoptedReason;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;

/**
 * Adopts each section of the shared configuration a replica holds from its provider, recording any it cannot adopt.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplicaDirectorySettings implements DirectorySettingsInterface
{
    public function __construct(
        private ReadEntryInterface $storage,
        private ConfigSections $sections,
        private SharedSyncState $sync,
        private StoredAccessRules $accessRules,
        private StoredLimitRules $limitRules,
        private ServedSchemas $schemas,
    ) {}

    /**
     * What it cannot adopt keeps the configured value and leaves the replica unavailable.
     */
    public function servedOver(ServerOptions $options): ServedSettings
    {
        $log = new NotAdoptedLog($options);
        // Without the provider's administrators it admits none, rather than those it was configured with itself.
        $configured = ServedSettings::ofOptions($options)->with(access: new AccessSettings());
        $adopted = $this->sync->isComplete()
            ? $this->adoptedOver(
                $configured,
                $log,
            )
            : null;

        // A refresh that began during the read may have changed only some of what was read.
        if ($adopted !== null && $this->sync->isComplete()) {
            return $adopted;
        }

        $log->record(
            ConfigDn::Shared->dn(),
            SharedConfigNotAdoptedReason::Incomplete,
        );

        return $configured->with(adoption: new SharedConfigAdoption(
            [ConfigDn::Shared->dn()],
            isCopyPartial: true,
        ));
    }

    public function servedSchema(): ResolvedSchema
    {
        return $this->schemas->readOrLastUsable();
    }

    public function ownsAny(): bool
    {
        return $this->sections->all() !== [];
    }

    private function adoptedOver(
        ServedSettings $served,
        NotAdoptedLog $log,
    ): ServedSettings {
        $unadopted = [];

        foreach ($this->sections->all() as $section) {
            $entry = $this->adoptable(
                $section,
                $log,
            );

            if ($entry === null) {
                $unadopted[] = $section->dn();

                continue;
            }

            $served = $section->storedOver(
                $served,
                $entry,
            );
        }

        $accessRules = $this->adoptableAccessRules($log);

        if ($accessRules === null) {
            $unadopted[] = ConfigDn::Access->dn();
        }

        $limitRules = $this->adoptableLimitRules($log);

        if ($limitRules === null) {
            $unadopted[] = ConfigDn::Limits->dn();
        }

        if (!$this->isSchemaAdoptable($log)) {
            $unadopted[] = ConfigDn::Schemas->dn();
        }

        return $served->with(
            searchLimits: $served->searchLimits->withRules(...$limitRules ?? []),
            access: $served->access->withRules(...$accessRules->rules ?? []),
            adoption: new SharedConfigAdoption($unadopted),
        );
    }

    private function adoptableAccessRules(NotAdoptedLog $log): ?ReadAccessRules
    {
        try {
            $read = $this->accessRules->read();
        } catch (UnreadableEntryException $e) {
            $log->recordUnreadable($e);

            return null;
        }

        $log->recordSkipped(...$read->skipped);

        return $read;
    }

    /**
     * @return list<StoredSearchLimitRule>|null
     */
    private function adoptableLimitRules(NotAdoptedLog $log): ?array
    {
        try {
            return $this->limitRules->read();
        } catch (UnreadableEntryException $e) {
            $log->recordUnreadable($e);

            return null;
        }
    }

    private function isSchemaAdoptable(NotAdoptedLog $log): bool
    {
        try {
            $this->schemas->read();
        } catch (UnreadableEntryException $e) {
            $log->recordUnreadable($e);

            return false;
        }

        return true;
    }

    /**
     * The section's stored entry, or null once the reason it cannot be adopted is logged.
     */
    private function adoptable(
        ConfigSectionInterface $section,
        NotAdoptedLog $log,
    ): ?Entry {
        $entry = $this->storage->find($section->dn()->normalize());

        if ($entry === null) {
            $log->record(
                $section->dn(),
                SharedConfigNotAdoptedReason::Missing,
            );

            return null;
        }

        try {
            $section->assertValid($entry);
        } catch (InvalidArgumentException $e) {
            $log->record(
                $section->dn(),
                SharedConfigNotAdoptedReason::Invalid,
                $e,
            );

            return null;
        }

        return $entry;
    }
}

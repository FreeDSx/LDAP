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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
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
    ) {}

    /**
     * What it cannot adopt keeps the configured value and leaves the replica unavailable.
     */
    public function servedOver(ServerOptions $options): ServedSettings
    {
        // Without the provider's administrators it admits none, rather than those it was configured with itself.
        $served = ServedSettings::ofOptions($options)->with(access: new AccessSettings());

        if (!$this->sync->isComplete()) {
            self::notAdopted(
                $options,
                ConfigDn::Shared->dn(),
                SharedConfigNotAdoptedReason::Incomplete,
            );

            return $served->with(adoption: new SharedConfigAdoption(
                [ConfigDn::Shared->dn()],
                isCopyPartial: true,
            ));
        }

        $unadopted = [];

        foreach ($this->sections->all() as $section) {
            $entry = $this->adoptable(
                $section,
                $options,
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

        return $served->with(adoption: new SharedConfigAdoption($unadopted));
    }

    public function ownsAny(): bool
    {
        return $this->sections->all() !== [];
    }

    /**
     * The section's stored entry, or null once the reason it cannot be adopted is logged.
     */
    private function adoptable(
        ConfigSectionInterface $section,
        ServerOptions $options,
    ): ?Entry {
        $entry = $this->storage->find($section->dn()->normalize());

        if ($entry === null) {
            self::notAdopted(
                $options,
                $section->dn(),
                SharedConfigNotAdoptedReason::Missing,
            );

            return null;
        }

        try {
            $section->assertValid($entry);
        } catch (InvalidArgumentException $e) {
            self::notAdopted(
                $options,
                $section->dn(),
                SharedConfigNotAdoptedReason::Invalid,
                $e,
            );

            return null;
        }

        return $entry;
    }

    private static function notAdopted(
        ServerOptions $options,
        Dn $dn,
        SharedConfigNotAdoptedReason $reason,
        ?InvalidArgumentException $cause = null,
    ): void {
        (new EventLogger(
            $options->getLogger(),
            $options->getEventLogPolicy(),
        ))->record(
            ServerEvent::SharedConfigNotAdopted,
            [
                EventContext::DN => $dn->toString(),
                EventContext::REASON => $reason->value,
            ],
            cause: $cause,
        );
    }
}

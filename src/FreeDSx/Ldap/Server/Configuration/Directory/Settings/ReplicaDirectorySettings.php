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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SharedConfigNotAdoptedReason;
use FreeDSx\Ldap\ServerOptions;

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
        private SharedConfigAdoptions $adoptions,
    ) {}

    /**
     * A section it cannot adopt keeps the configured value and leaves the replica unavailable, never failing a start.
     */
    public function applyTo(ServerOptions $options): void
    {
        $unadopted = [];

        foreach ($this->sections->all() as $section) {
            if (!$this->adopt($section, $options)) {
                $unadopted[] = $section->dn();
            }
        }

        $this->adoptions->record(
            $options,
            new SharedConfigAdoption($unadopted),
        );
    }

    public function ownsAny(): bool
    {
        return $this->sections->all() !== [];
    }

    private function adopt(
        ConfigSectionInterface $section,
        ServerOptions $options,
    ): bool {
        $entry = $this->storage->find($section->dn()->normalize());

        if ($entry === null) {
            self::notAdopted(
                $options,
                $section,
                SharedConfigNotAdoptedReason::Missing,
            );

            return false;
        }

        try {
            $section->assertValid($entry);
        } catch (InvalidArgumentException $e) {
            self::notAdopted(
                $options,
                $section,
                SharedConfigNotAdoptedReason::Invalid,
                $e,
            );

            return false;
        }

        $section->applyTo(
            $options,
            $entry,
        );

        return true;
    }

    private static function notAdopted(
        ServerOptions $options,
        ConfigSectionInterface $section,
        SharedConfigNotAdoptedReason $reason,
        ?InvalidArgumentException $cause = null,
    ): void {
        (new EventLogger(
            $options->getLogger(),
            $options->getEventLogPolicy(),
        ))->record(
            ServerEvent::SharedConfigNotAdopted,
            [
                EventContext::DN => $section->dn()->toString(),
                EventContext::REASON => $reason->value,
            ],
            cause: $cause,
        );
    }
}

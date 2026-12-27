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

use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\ServerOptions;

/**
 * Reads each section the directory owns from storage, leaving a section with no stored entry as configured.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DirectorySettings implements DirectorySettingsInterface
{
    public function __construct(
        private ReadEntryInterface $storage,
        private ConfigSections $sections,
        private StoredAccessRules $rules,
    ) {}

    public function servedOver(ServerOptions $options): ServedSettings
    {
        $served = ServedSettings::ofOptions($options);

        foreach ($this->sections->all() as $section) {
            $entry = $this->storage->find($section->dn()->normalize());

            if ($entry !== null) {
                $served = $section->storedOver(
                    $served,
                    $entry,
                );
            }
        }

        $read = $this->rules->read();
        (new NotAdoptedLog($options))->recordSkipped(...$read->skipped);

        return $served->with(access: $served->access->withRules(...$read->rules));
    }

    public function ownsAny(): bool
    {
        return $this->sections->all() !== [];
    }
}

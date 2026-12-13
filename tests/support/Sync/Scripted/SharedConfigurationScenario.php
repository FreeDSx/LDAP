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

namespace Tests\Support\FreeDSx\Ldap\Sync\Scripted;

/**
 * Syncs the data as usual, leaving the sync of the shared configuration to the scenario.
 */
abstract class SharedConfigurationScenario extends ResumedRefreshScenario implements
    ScriptedSharedConfigurationInterface
{
    protected function resumedRefresh(ScriptedSyncMessages $messages): array
    {
        return [
            $messages->refreshDelete(
                true,
                self::UPDATED_COOKIE,
            ),
        ];
    }
}

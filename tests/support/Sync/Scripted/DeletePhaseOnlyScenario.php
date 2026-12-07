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
 * Resumes with only a delete phase, which sends its deletes explicitly and leaves unmentioned entries as they are.
 */
final class DeletePhaseOnlyScenario extends ResumedRefreshScenario
{
    protected function resumedRefresh(ScriptedSyncMessages $messages): array
    {
        return [
            $this->add(
                $messages,
                self::ADDED_DN,
            ),
            $this->deleted(
                $messages,
                self::DELETED_DN,
            ),
            $messages->refreshDelete(
                true,
                self::UPDATED_COOKIE,
            ),
        ];
    }
}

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

use FreeDSx\Ldap\Protocol\LdapMessageResponse;

/**
 * Resumes with a present phase followed by a delete phase (RFC 4533 §3.3.2), leaving one entry unmentioned.
 */
final class PresentThenDeletePhasesScenario extends ResumedRefreshScenario
{
    protected function resumedRefresh(ScriptedSyncMessages $messages): array
    {
        $sent = array_map(
            fn(string $dn): LdapMessageResponse => $this->present(
                $messages,
                $dn,
            ),
            [
                self::BASE_DN,
                self::USER_DN,
                self::PEOPLE_DN,
                self::KEPT_DN,
                self::DELETED_DN,
            ],
        );
        $sent[] = $this->add(
            $messages,
            self::ADDED_DN,
        );
        $sent[] = $messages->refreshPresent(
            false,
            null,
        );
        $sent[] = $this->deleted(
            $messages,
            self::DELETED_DN,
        );
        $sent[] = $this->add(
            $messages,
            self::DELETE_PHASE_ADDED_DN,
        );
        $sent[] = $messages->refreshDelete(
            true,
            self::UPDATED_COOKIE,
        );

        return $sent;
    }
}

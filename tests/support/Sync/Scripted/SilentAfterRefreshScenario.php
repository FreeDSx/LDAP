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
 * Completes each refresh, then sends nothing while the listen stays open, as a provider without keepalives does.
 */
final class SilentAfterRefreshScenario implements ScriptedSyncScenarioInterface
{
    private const REFRESHED_COOKIE = 'refreshed';

    public function reply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        return ScriptedSyncReply::thenHold($cookie === null
            ? $messages->refreshPresent(
                true,
                self::REFRESHED_COOKIE,
            )
            : $messages->refreshDelete(
                true,
                null,
            ));
    }
}

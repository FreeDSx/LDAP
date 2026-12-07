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
 * Refuses a stale cookie with e-syncRefreshRequired and an empty cookie, which asks for a full refresh.
 */
final class RefreshRequiredScenario implements ScriptedSyncScenarioInterface
{
    public const STALE_COOKIE = 'stale';

    public const REFRESHED_COOKIE = 'refreshed';

    public function reply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        return ScriptedSyncReply::thenHold(match ($cookie) {
            self::STALE_COOKIE => $messages->refreshRequired(''),
            null => $messages->done(self::REFRESHED_COOKIE),
            default => $messages->done(),
        });
    }
}

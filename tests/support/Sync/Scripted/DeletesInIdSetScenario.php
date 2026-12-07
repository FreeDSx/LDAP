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
 * Resumes a listen from the saved cookie, then sends the deletes since as an idSet carrying the next cookie.
 */
final class DeletesInIdSetScenario implements ScriptedSyncScenarioInterface
{
    public const SAVED_COOKIE = 'before-deletes';

    public const NEXT_COOKIE = 'after-deletes';

    public const DELETED_UUID = '00000000-0000-4000-8000-000000000004';

    public function reply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);
        if ($cookie !== self::SAVED_COOKIE) {
            return ScriptedSyncReply::thenHold(
                $messages->refreshDelete(
                    true,
                    null,
                ),
                $messages->done(),
            );
        }

        return ScriptedSyncReply::thenHold(
            $messages->refreshDelete(
                true,
                null,
            ),
            $messages->deletedIdSet(
                [self::DELETED_UUID],
                self::NEXT_COOKIE,
            ),
            $messages->done(),
        );
    }
}

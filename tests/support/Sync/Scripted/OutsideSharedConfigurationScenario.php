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
 * Syncs the data as usual, but sends the shared configuration an entry outside it.
 */
final class OutsideSharedConfigurationScenario extends ResumedRefreshScenario implements
    ScriptedSharedConfigurationInterface
{
    public const STRAY_DN = 'cn=stray,dc=foo,dc=bar';

    private const STRAY_UUID = '00000000-0000-4000-8000-0000000000ff';

    public function replyShared(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        return ScriptedSyncReply::thenHold(
            $messages->add(
                self::STRAY_DN,
                ScriptedSyncMessages::person('stray'),
                self::STRAY_UUID,
            ),
            $messages->refreshPresent(
                true,
                null,
            ),
        );
    }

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

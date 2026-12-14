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

use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * Sends the shared configuration a full refresh, and a change only a sync resumed from that refresh's cookie gets.
 */
final class SharedConfigurationResumeScenario extends SharedConfigurationScenario
{
    public const REFRESHED_COOKIE = 'shared-refreshed';

    public const RESUMED = 'resumed';

    public function replyShared(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        if ($cookie === self::REFRESHED_COOKIE) {
            return ScriptedSyncReply::thenHold(
                $messages->modify(
                    ConfigDn::Limits->value,
                    ScriptedSharedSections::attributes(ConfigDn::Limits->value) + ['description' => [self::RESUMED]],
                    ScriptedSharedSections::LIMITS_UUID,
                ),
                $messages->refreshDelete(
                    true,
                    'shared-resumed',
                ),
            );
        }

        return ScriptedSyncReply::thenHold(
            ...ScriptedSharedSections::adds($messages),
            ...[
                $messages->refreshPresent(
                    true,
                    self::REFRESHED_COOKIE,
                ),
            ],
        );
    }
}

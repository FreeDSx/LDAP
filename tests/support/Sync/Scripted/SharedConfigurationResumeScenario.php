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
 * Sends the shared configuration a full refresh, and an entry only a sync resumed from that refresh's cookie gets.
 */
final class SharedConfigurationResumeScenario extends SharedConfigurationScenario
{
    public const REFRESHED_COOKIE = 'shared-refreshed';

    private const FULL_UUID = '00000000-0000-4000-8000-0000000000a1';

    private const RESUMED_UUID = '00000000-0000-4000-8000-0000000000a2';

    public function replyShared(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        if ($cookie === self::REFRESHED_COOKIE) {
            return ScriptedSyncReply::thenHold(
                $messages->add(
                    ConfigDn::Auth->value,
                    self::section('auth'),
                    self::RESUMED_UUID,
                ),
                $messages->refreshDelete(
                    true,
                    'shared-resumed',
                ),
            );
        }

        return ScriptedSyncReply::thenHold(
            $messages->add(
                ConfigDn::Limits->value,
                self::section('limits'),
                self::FULL_UUID,
            ),
            $messages->refreshPresent(
                true,
                self::REFRESHED_COOKIE,
            ),
        );
    }

    /**
     * @return array<string, list<string>>
     */
    private static function section(string $cn): array
    {
        return [
            'objectClass' => [
                'top',
                'freeDSxServerConfig',
            ],
            'cn' => [$cn],
        ];
    }
}

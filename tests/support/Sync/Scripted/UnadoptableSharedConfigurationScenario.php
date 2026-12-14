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
 * Syncs the data as usual, but sends a shared configuration requiring a protected connection the replica cannot offer.
 */
final class UnadoptableSharedConfigurationScenario extends SharedConfigurationScenario
{
    private const AUTH_UUID = '00000000-0000-4000-8000-0000000000c2';

    public function replyShared(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        return ScriptedSyncReply::thenHold(
            ...ScriptedSharedSections::adds($messages),
            ...[
                $messages->modify(
                    ConfigDn::Auth->value,
                    ScriptedSharedSections::attributes(ConfigDn::Auth->value)
                        + ['freeDSxAuthConfidentiality' => ['allOperations']],
                    self::AUTH_UUID,
                ),
                $messages->refreshPresent(
                    true,
                    null,
                ),
            ],
        );
    }
}

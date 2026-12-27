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

use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;

/**
 * Sends a shared configuration with a deny of a right that no server of this version knows.
 */
final class UnreadableAccessRuleScenario extends SharedConfigurationScenario
{
    private const RULE = 'from a later version';

    private const RULE_UUID = '00000000-0000-4000-8000-0000000000c3';

    public function replyShared(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        return ScriptedSyncReply::thenHold(
            ...ScriptedSharedSections::adds($messages),
            ...[
                $messages->add(
                    AccessRuleFixture::dn(self::RULE),
                    AccessRuleFixture::denyAttributes(
                        self::RULE,
                        [AccessRuleEntry::RIGHT => ['teleport']],
                    ),
                    self::RULE_UUID,
                ),
                $messages->refreshPresent(
                    true,
                    null,
                ),
            ],
        );
    }
}

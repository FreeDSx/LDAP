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

use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;

/**
 * Sends a shared configuration with a search limit rule that holds a limit no server of this version knows.
 */
final class UnreadableLimitRuleScenario extends SharedConfigurationScenario
{
    private const RULE = 'from a later version';

    private const RULE_UUID = '00000000-0000-4000-8000-0000000000c4';

    public function replyShared(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        return ScriptedSyncReply::thenHold(
            ...ScriptedSharedSections::adds($messages),
            ...[
                $messages->add(
                    LimitRuleFixture::dn(self::RULE),
                    LimitRuleFixture::attributes(
                        self::RULE,
                        ['freeDSxLimitPerHour' => ['5']],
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

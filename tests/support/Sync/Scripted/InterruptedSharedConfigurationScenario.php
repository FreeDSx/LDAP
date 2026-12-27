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
 * Syncs the data as usual, but closes each refresh of the shared configuration part way through its changes.
 */
final class InterruptedSharedConfigurationScenario extends SharedConfigurationScenario
{
    public function replyShared(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        return ScriptedSyncReply::thenClose((new ScriptedSyncMessages($messageId))->modify(
            ConfigDn::Limits->value,
            ScriptedSharedSections::attributes(ConfigDn::Limits->value),
            ScriptedSharedSections::LIMITS_UUID,
        ));
    }
}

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

use FreeDSx\Ldap\Operation\ResultCode;

/**
 * Syncs the data as usual, but refuses the shared configuration as a provider does to an identity that is not a node.
 */
final class SharedConfigurationRefusedScenario extends SharedConfigurationScenario
{
    public function replyShared(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        return ScriptedSyncReply::thenHold((new ScriptedSyncMessages($messageId))->failed(
            ResultCode::UNWILLING_TO_PERFORM,
        ));
    }
}

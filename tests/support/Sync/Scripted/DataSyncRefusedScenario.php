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
 * Refuses every sync of the data, while the shared configuration syncs as usual.
 */
final class DataSyncRefusedScenario implements ScriptedSyncScenarioInterface
{
    public function reply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        return ScriptedSyncReply::thenHold((new ScriptedSyncMessages($messageId))->failed(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
        ));
    }
}

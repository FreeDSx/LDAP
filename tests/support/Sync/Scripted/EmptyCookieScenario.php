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
 * Ends every poll with no changes and an empty cookie, as OpenLDAP does when nothing changed.
 */
final class EmptyCookieScenario implements ScriptedSyncScenarioInterface
{
    public function reply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        return ScriptedSyncReply::thenHold((new ScriptedSyncMessages($messageId))->done(''));
    }
}

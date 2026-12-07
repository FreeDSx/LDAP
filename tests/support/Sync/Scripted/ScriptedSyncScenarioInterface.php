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
 * What a scripted provider sends for each sync search, chosen by the cookie the search carries.
 */
interface ScriptedSyncScenarioInterface
{
    public function reply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply;
}

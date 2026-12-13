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
 * A scenario that scripts the sync of the shared configuration as well, which otherwise has nothing to send.
 */
interface ScriptedSharedConfigurationInterface
{
    public function replyShared(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply;
}

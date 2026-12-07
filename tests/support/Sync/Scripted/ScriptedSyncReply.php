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

use FreeDSx\Ldap\Protocol\LdapMessageResponse;

/**
 * The messages a scripted provider answers a sync search with, and whether it then closes the connection.
 */
final class ScriptedSyncReply
{
    /**
     * @param list<LdapMessageResponse> $messages
     */
    private function __construct(
        public readonly array $messages,
        public readonly bool $close,
    ) {}

    public static function thenHold(LdapMessageResponse ...$messages): self
    {
        return new self(
            array_values($messages),
            false,
        );
    }

    public static function thenClose(LdapMessageResponse ...$messages): self
    {
        return new self(
            array_values($messages),
            true,
        );
    }
}

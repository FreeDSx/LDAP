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
 * Ends a refresh, then sends persisted changes whose Sync State Controls carry the cookie, as OpenLDAP and 389DS do.
 */
final class PersistStateCookiesScenario implements ScriptedSyncScenarioInterface
{
    public const REFRESHED_COOKIE = 'refreshed';

    public const MODIFIED_COOKIE = 'after-modify';

    public const ADDED_COOKIE = 'after-add';

    private const ALICE_DN = 'cn=alice,dc=foo,dc=bar';

    private const ALICE_UUID = '00000000-0000-4000-8000-000000000003';

    private const CAROL_DN = 'cn=carol,dc=foo,dc=bar';

    private const CAROL_UUID = '00000000-0000-4000-8000-000000000006';

    public function reply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        return ScriptedSyncReply::thenHold(
            $messages->add(
                self::ALICE_DN,
                ScriptedSyncMessages::person('alice'),
                self::ALICE_UUID,
            ),
            $messages->refreshPresent(
                true,
                self::REFRESHED_COOKIE,
            ),
            $messages->modify(
                self::ALICE_DN,
                ScriptedSyncMessages::person('alice'),
                self::ALICE_UUID,
                self::MODIFIED_COOKIE,
            ),
            $messages->add(
                self::CAROL_DN,
                ScriptedSyncMessages::person('carol'),
                self::CAROL_UUID,
                self::ADDED_COOKIE,
            ),
        );
    }
}

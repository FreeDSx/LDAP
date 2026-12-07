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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;

/**
 * Sends a full refresh, then resumes from its cookie with a refresh and one persisted change that marks it handled.
 */
abstract class ResumedRefreshScenario implements ScriptedSyncScenarioInterface
{
    public const KEPT_DN = 'cn=alice,ou=people,dc=foo,dc=bar';

    public const DELETED_DN = 'cn=bob,ou=people,dc=foo,dc=bar';

    public const LEFT_OUT_DN = 'cn=stale,ou=people,dc=foo,dc=bar';

    public const ADDED_DN = 'cn=carol,ou=people,dc=foo,dc=bar';

    public const DELETE_PHASE_ADDED_DN = 'cn=dave,ou=people,dc=foo,dc=bar';

    public const PERSISTED_DN = 'cn=erin,ou=people,dc=foo,dc=bar';

    protected const BASE_DN = 'dc=foo,dc=bar';

    protected const USER_DN = 'cn=user,dc=foo,dc=bar';

    protected const PEOPLE_DN = 'ou=people,dc=foo,dc=bar';

    protected const UPDATED_COOKIE = 'updated';

    private const REFRESHED_COOKIE = 'refreshed';

    private const PERSISTED_COOKIE = 'persisted';

    private const UUIDS = [
        self::BASE_DN => '00000000-0000-4000-8000-000000000001',
        self::USER_DN => '00000000-0000-4000-8000-000000000002',
        self::PEOPLE_DN => '00000000-0000-4000-8000-000000000003',
        self::KEPT_DN => '00000000-0000-4000-8000-000000000004',
        self::DELETED_DN => '00000000-0000-4000-8000-000000000005',
        self::LEFT_OUT_DN => '00000000-0000-4000-8000-000000000006',
        self::ADDED_DN => '00000000-0000-4000-8000-000000000007',
        self::DELETE_PHASE_ADDED_DN => '00000000-0000-4000-8000-000000000008',
        self::PERSISTED_DN => '00000000-0000-4000-8000-000000000009',
    ];

    public function reply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        return match ($cookie) {
            null => $this->fullRefresh($messages),
            self::REFRESHED_COOKIE => $this->resume($messages),
            default => ScriptedSyncReply::thenHold(),
        };
    }

    /**
     * The messages of the resumed refresh, up to and including the one that ends it.
     *
     * @return list<LdapMessageResponse>
     */
    abstract protected function resumedRefresh(ScriptedSyncMessages $messages): array;

    protected function add(
        ScriptedSyncMessages $messages,
        string $dn,
        ?string $cookie = null,
    ): LdapMessageResponse {
        return $messages->add(
            $dn,
            $this->attributes($dn),
            self::UUIDS[$dn],
            $cookie,
        );
    }

    protected function present(
        ScriptedSyncMessages $messages,
        string $dn,
    ): LdapMessageResponse {
        return $messages->present(
            $dn,
            self::UUIDS[$dn],
        );
    }

    protected function deleted(
        ScriptedSyncMessages $messages,
        string $dn,
    ): LdapMessageResponse {
        return $messages->deletedIdSet(
            [self::UUIDS[$dn]],
            null,
        );
    }

    /**
     * The listen ends once the content is sent, and the consumer resumes it from the refreshed cookie.
     */
    private function fullRefresh(ScriptedSyncMessages $messages): ScriptedSyncReply
    {
        $sent = array_map(
            fn(string $dn): LdapMessageResponse => $this->add(
                $messages,
                $dn,
            ),
            [
                self::BASE_DN,
                self::USER_DN,
                self::PEOPLE_DN,
                self::KEPT_DN,
                self::DELETED_DN,
                self::LEFT_OUT_DN,
            ],
        );
        $sent[] = $messages->refreshPresent(
            true,
            self::REFRESHED_COOKIE,
        );
        $sent[] = $messages->done(self::REFRESHED_COOKIE);

        return ScriptedSyncReply::thenClose(...$sent);
    }

    private function resume(ScriptedSyncMessages $messages): ScriptedSyncReply
    {
        $sent = $this->resumedRefresh($messages);
        $sent[] = $this->add(
            $messages,
            self::PERSISTED_DN,
            self::PERSISTED_COOKIE,
        );

        return ScriptedSyncReply::thenHold(...$sent);
    }

    /**
     * @return array<string, list<string>>
     */
    private function attributes(string $dn): array
    {
        return match ($dn) {
            self::BASE_DN => [
                'objectClass' => ['domain'],
                'dc' => ['foo'],
            ],
            self::PEOPLE_DN => [
                'objectClass' => ['organizationalUnit'],
                'ou' => ['people'],
            ],
            // The harness reads the replica back by binding with this password.
            self::USER_DN => ScriptedSyncMessages::person('user') + [
                'userPassword' => ['{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ='],
            ],
            default => ScriptedSyncMessages::person((new Dn($dn))->getRdn()->getValue()),
        };
    }
}

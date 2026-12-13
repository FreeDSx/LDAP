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

use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncIdSet;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshDelete;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshPresent;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;

/**
 * Builds the RFC 4533 messages a scripted provider sends in answer to one sync search.
 */
final class ScriptedSyncMessages
{
    public function __construct(private readonly int $messageId) {}

    /**
     * @return array<string, list<string>>
     */
    public static function person(string $cn): array
    {
        return [
            'objectClass' => ['inetOrgPerson'],
            'cn' => [$cn],
            'sn' => [$cn],
        ];
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    public function add(
        string $dn,
        array $attributes,
        string $uuid,
        ?string $cookie = null,
    ): LdapMessageResponse {
        return $this->entry(
            SyncStateControl::STATE_ADD,
            Entry::fromArray(
                $dn,
                $attributes,
            ),
            $uuid,
            $cookie,
        );
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    public function modify(
        string $dn,
        array $attributes,
        string $uuid,
        ?string $cookie = null,
    ): LdapMessageResponse {
        return $this->entry(
            SyncStateControl::STATE_MODIFY,
            Entry::fromArray(
                $dn,
                $attributes,
            ),
            $uuid,
            $cookie,
        );
    }

    public function present(
        string $dn,
        string $uuid,
    ): LdapMessageResponse {
        return $this->entry(
            SyncStateControl::STATE_PRESENT,
            new Entry($dn),
            $uuid,
        );
    }

    public function refreshPresent(
        bool $refreshDone,
        ?string $cookie,
    ): LdapMessageResponse {
        return new LdapMessageResponse(
            $this->messageId,
            new SyncRefreshPresent(
                $refreshDone,
                $cookie,
            ),
        );
    }

    public function refreshDelete(
        bool $refreshDone,
        ?string $cookie,
    ): LdapMessageResponse {
        return new LdapMessageResponse(
            $this->messageId,
            new SyncRefreshDelete(
                $refreshDone,
                $cookie,
            ),
        );
    }

    /**
     * A set of entries deleted since the cookie the search carried.
     *
     * @param list<string> $uuids
     */
    public function deletedIdSet(
        array $uuids,
        ?string $cookie,
    ): LdapMessageResponse {
        return new LdapMessageResponse(
            $this->messageId,
            new SyncIdSet(
                array_map(
                    self::uuidBytes(...),
                    $uuids,
                ),
                true,
                $cookie,
            ),
        );
    }

    public function done(?string $cookie = null): LdapMessageResponse
    {
        return new LdapMessageResponse(
            $this->messageId,
            new SearchResultDone(ResultCode::SUCCESS),
            new SyncDoneControl($cookie),
        );
    }

    public function failed(int $resultCode): LdapMessageResponse
    {
        return new LdapMessageResponse(
            $this->messageId,
            new SearchResultDone($resultCode),
        );
    }

    public function refreshRequired(?string $cookie): LdapMessageResponse
    {
        return new LdapMessageResponse(
            $this->messageId,
            new SearchResultDone(ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED),
            new SyncDoneControl($cookie),
        );
    }

    private function entry(
        int $state,
        Entry $entry,
        string $uuid,
        ?string $cookie = null,
    ): LdapMessageResponse {
        return new LdapMessageResponse(
            $this->messageId,
            new SearchResultEntry($entry),
            new SyncStateControl(
                $state,
                self::uuidBytes($uuid),
                $cookie,
            ),
        );
    }

    private static function uuidBytes(string $uuid): string
    {
        return (string) hex2bin(str_replace(
            '-',
            '',
            $uuid,
        ));
    }
}

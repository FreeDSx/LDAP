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

namespace FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use function array_diff_key;
use function strtolower;

/**
 * Who is in a policy's deny, allow and administrators groups, nested groups included, by entryUUID.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CredentialMemberSets
{
    /**
     * @param array<string, true> $denied The lowercased entryUUID of each deny group member.
     * @param array<string, true> $allowed The lowercased entryUUID of each allow group member.
     * @param array<string, true> $administrators The lowercased entryUUID of each administrators group member.
     */
    public function __construct(
        private array $denied = [],
        private array $allowed = [],
        private array $administrators = [],
    ) {}

    public function of(string $entryUuid): AccountMemberships
    {
        $entryUuid = strtolower($entryUuid);

        return new AccountMemberships(
            isset($this->denied[$entryUuid]),
            isset($this->allowed[$entryUuid]),
            isset($this->administrators[$entryUuid]),
        );
    }

    /**
     * Who joined or left any one kind of group since the sets given, as a move between kinds changes no union.
     *
     * @return array<string, true>
     */
    public function changedFrom(self $old): array
    {
        $kinds = [
            [$this->denied, $old->denied],
            [$this->allowed, $old->allowed],
            [$this->administrators, $old->administrators],
        ];
        $changed = [];

        foreach ($kinds as [$now, $before]) {
            $changed += array_diff_key(
                $now,
                $before,
            ) + array_diff_key(
                $before,
                $now,
            );
        }

        return $changed;
    }
}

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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Seed;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\ServerOptions;

use function in_array;

/**
 * The password policy of a server-owned account, seeded to delay wrong passwords without lockout, expiry or a reset.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SystemPolicyEntry implements SeededEntryInterface
{
    private const MANAGER_MIN_LENGTH = 15;

    private Dn $dn;

    /**
     * @param bool $neverLocks Whether the policy must keep a guessable name from being locked out or forced to change.
     * @param int<0, max>|null $minLength
     */
    private function __construct(
        private ConfigDn $at,
        private bool $neverLocks,
        private bool $storesVerifiers,
        private ?int $minLength = null,
    ) {
        $this->dn = $at->dn();
    }

    public static function forManager(): self
    {
        return new self(
            ConfigDn::ManagerPolicy,
            neverLocks: false,
            storesVerifiers: false,
            minLength: self::MANAGER_MIN_LENGTH,
        );
    }

    /**
     * A node's secret is stored as a SCRAM verifier, which the manager's password is kept off, and has its own minimum.
     */
    public static function forNodes(): self
    {
        return new self(
            ConfigDn::NodePolicy,
            neverLocks: true,
            storesVerifiers: true,
        );
    }

    public function dn(): Dn
    {
        return $this->dn;
    }

    public function settings(): array
    {
        return [
            PasswordPolicyOid::NAME_PWD_ATTRIBUTE,
            PasswordPolicyOid::NAME_PWD_LOCKOUT,
            PasswordPolicyOid::NAME_PWD_MAX_AGE,
            PasswordPolicyOid::NAME_PWD_MUST_CHANGE,
            PasswordPolicyOid::NAME_PWD_MIN_DELAY,
            PasswordPolicyOid::NAME_PWD_MAX_DELAY,
            PasswordPolicyOid::NAME_PWD_FAILURE_COUNT_INTERVAL,
            PasswordPolicyOid::NAME_PWD_STORAGE_SCHEME,
            PasswordPolicyOid::NAME_PWD_MIN_LENGTH,
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        return PolicyEntry::build(
            $this->at,
            new PasswordPolicy(
                quality: new PasswordQualityRules(minLength: $this->minLength),
                change: new PasswordChangeRules(mustChange: false),
                expiration: new PasswordExpirationRules(maxAge: 0),
                // A guessable name that never locks has its wrong passwords slowed instead.
                lockout: new PasswordLockoutRules(
                    enabled: false,
                    failureCountInterval: 300,
                    minDelay: 1,
                    maxDelay: 5,
                ),
                storageScheme: $this->storesVerifiers
                    ? PasswordStorageScheme::ScramSha256
                    : null,
            ),
        );
    }

    public function isOverridden(
        Entry $stored,
        ServerOptions $options,
    ): bool {
        return false;
    }

    /**
     * @throws InvalidArgumentException when the entry is not a policy a bind can be held to, or one that would lock it
     */
    public function assertValid(Entry $entry): void
    {
        $policy = PolicyEntry::read($entry);

        if ($this->neverLocks && !self::neverLocks($policy)) {
            throw new InvalidArgumentException(
                'The node password policy cannot lock out, expire or force a change of a password.',
            );
        }
        if (!$this->hashesAboveTheFloor($policy)) {
            throw new InvalidArgumentException(
                'A system password policy can only store with a scheme that meets the minimum hash cost.',
            );
        }
    }

    private function hashesAboveTheFloor(PasswordPolicy $policy): bool
    {
        if ($this->storesVerifiers && $policy->storageScheme === PasswordStorageScheme::ScramSha256) {
            return true;
        }

        return in_array(
            $policy->storageScheme,
            [
                null,
                PasswordStorageScheme::Argon2,
                PasswordStorageScheme::Bcrypt,
            ],
            true,
        );
    }

    /**
     * Anyone who can guess a node's name could otherwise lock it out, and a node cannot reset its own password.
     */
    private static function neverLocks(PasswordPolicy $policy): bool
    {
        return $policy->lockout->enabled !== true
            && $policy->change->mustChange !== true
            && ($policy->expiration->maxAge ?? 0) === 0
            && ($policy->expiration->maxIdle ?? 0) === 0;
    }
}

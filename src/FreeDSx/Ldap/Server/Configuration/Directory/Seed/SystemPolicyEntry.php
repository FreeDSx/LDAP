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
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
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
    private Dn $dn;

    /**
     * @param bool $neverLocks Whether the policy must keep a guessable name from being locked out or forced to change.
     */
    private function __construct(
        ConfigDn $dn,
        private bool $neverLocks,
        private bool $storesVerifiers,
    ) {
        $this->dn = $dn->dn();
    }

    public static function forManager(): self
    {
        return new self(
            ConfigDn::ManagerPolicy,
            neverLocks: false,
            storesVerifiers: false,
        );
    }

    /**
     * A node's secret is stored as a SCRAM verifier, which the manager's password is kept off.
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
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        return Entry::fromArray(
            $this->dn->toString(),
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    PasswordPolicyOid::NAME_PWD_POLICY,
                ],
                'cn' => [$this->dn->getRdn()->getValue()],
                PasswordPolicyOid::NAME_PWD_ATTRIBUTE => [AttributeTypeOid::NAME_USER_PASSWORD],
                PasswordPolicyOid::NAME_PWD_LOCKOUT => ['FALSE'],
                PasswordPolicyOid::NAME_PWD_MAX_AGE => ['0'],
                PasswordPolicyOid::NAME_PWD_MUST_CHANGE => ['FALSE'],
                // A guessable name that never locks has its wrong passwords slowed instead.
                PasswordPolicyOid::NAME_PWD_MIN_DELAY => ['1'],
                PasswordPolicyOid::NAME_PWD_MAX_DELAY => ['5'],
                PasswordPolicyOid::NAME_PWD_FAILURE_COUNT_INTERVAL => ['300'],
                ...($this->storesVerifiers ? [PasswordPolicyOid::NAME_PWD_STORAGE_SCHEME => ['scram-sha-256']] : []),
            ],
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
        if (!PasswordPolicyResolver::isPolicy($entry)) {
            throw new InvalidArgumentException('A system password policy must keep the pwdPolicy object class.');
        }

        try {
            $policy = PasswordPolicy::fromEntry($entry);
        } catch (PasswordPolicyException $e) {
            throw new InvalidArgumentException(
                $e->getMessage(),
                previous: $e,
            );
        }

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

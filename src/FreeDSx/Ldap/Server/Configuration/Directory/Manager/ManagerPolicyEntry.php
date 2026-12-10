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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Manager;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\SeededEntryInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\ServerOptions;

/**
 * The manager's password policy, seeded to delay wrong passwords without lockout, expiry or a forced change.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ManagerPolicyEntry implements SeededEntryInterface
{
    public const DN = 'cn=manager,' . ConfigContextBuilder::PASSWORD_POLICIES_DN;

    private Dn $dn;

    public function __construct()
    {
        $this->dn = new Dn(self::DN);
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
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        return Entry::fromArray(
            self::DN,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    PasswordPolicyOid::NAME_PWD_POLICY,
                ],
                'cn' => ['manager'],
                PasswordPolicyOid::NAME_PWD_ATTRIBUTE => [AttributeTypeOid::NAME_USER_PASSWORD],
                PasswordPolicyOid::NAME_PWD_LOCKOUT => ['FALSE'],
                PasswordPolicyOid::NAME_PWD_MAX_AGE => ['0'],
                PasswordPolicyOid::NAME_PWD_MUST_CHANGE => ['FALSE'],
                // A well-known name that never locks has its wrong passwords slowed instead.
                PasswordPolicyOid::NAME_PWD_MIN_DELAY => ['1'],
                PasswordPolicyOid::NAME_PWD_MAX_DELAY => ['5'],
                PasswordPolicyOid::NAME_PWD_FAILURE_COUNT_INTERVAL => ['300'],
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
     * @throws InvalidArgumentException when the entry is not a policy a bind can be held to
     */
    public function assertValid(Entry $entry): void
    {
        if (!PasswordPolicyResolver::isPolicy($entry)) {
            throw new InvalidArgumentException('The manager password policy must keep the pwdPolicy object class.');
        }

        try {
            PasswordPolicy::fromEntry($entry);
        } catch (PasswordPolicyException $e) {
            throw new InvalidArgumentException(
                $e->getMessage(),
                previous: $e,
            );
        }
    }
}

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
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\SeededEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\SystemPolicyEntry;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerOptions;

use function count;
use function sprintf;

/**
 * The manager super-user, first stored with the configured password and governed by its own lenient policy.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ManagerEntry implements SeededEntryInterface
{
    public const DN = 'cn=manager,' . NamingContextRegistry::CONFIG_SUFFIX;

    private const OBJECT_CLASS = 'freeDSxManager';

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
            AttributeTypeOid::NAME_USER_PASSWORD,
            PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        $entry = Entry::fromArray(
            self::DN,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => ['manager'],
                PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY => [SystemPolicyEntry::MANAGER_DN],
            ],
        );
        $password = $options->getManagerPassword();

        // With no password configured the entry is stored unable to bind until one is given to it.
        return $password === null
            ? $entry
            : $entry->set(
                AttributeTypeOid::NAME_USER_PASSWORD,
                $password,
            );
    }

    public function isOverridden(
        Entry $stored,
        ServerOptions $options,
    ): bool {
        $configured = $options->getManagerPassword();

        return $configured !== null
            && $stored->get(AttributeTypeOid::NAME_USER_PASSWORD)?->getValues() !== [$configured];
    }

    /**
     * @throws InvalidArgumentException when the entry names any policy but its own, which no recovery could then read
     */
    public function assertValid(Entry $entry): void
    {
        $pointers = $entry->get(PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY)?->getValues() ?? [];
        $policy = new Dn(SystemPolicyEntry::MANAGER_DN);

        // A write can leave the linked pointer unread, and an entry with none falls back to a policy that can be read.
        if ($pointers === []) {
            return;
        }
        if (count($pointers) === 1 && Dn::isValid($pointers[0]) && $policy->equals(new Dn($pointers[0]))) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The manager is governed only by %s.',
            SystemPolicyEntry::MANAGER_DN,
        ));
    }
}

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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Policy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;

use function sprintf;
use function strtolower;

/**
 * Keeps each shared password policy stored while the default or an assignment names it, inside a write's transaction.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SharedPolicyGuard
{
    public function __construct(
        private ReadEntryInterface $storage,
        private ListEntryInterface $lister,
        private RowLockableInterface $locks,
    ) {}

    /**
     * Refuses the password settings when the default policy they name is not stored.
     *
     * @throws OperationException
     */
    public function assertNamesStored(Entry $entry): void
    {
        if (!$entry->getDn()->equals(ConfigDn::Password->dn())) {
            return;
        }

        $default = self::defaultOf($entry);
        if ($default === null || $this->locks->lockForReference($default->normalize())) {
            return;
        }

        throw new OperationException(
            'The default password policy must name an entry that exists.',
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }

    /**
     * What a delete of the entry locks before it reads anything, to keep the default from moving to it meanwhile.
     *
     * @return list<Dn>
     */
    public function locksToDelete(Dn $dn): array
    {
        return PolicyEntry::isShared($dn)
            ? [ConfigDn::Password->dn()->normalize()]
            : [];
    }

    /**
     * @throws OperationException when the entry is the default policy, or one an entry is assigned
     */
    public function assertDeletable(Dn $dn): void
    {
        if (!PolicyEntry::isShared($dn)) {
            return;
        }
        if ($this->isDefault($dn)) {
            self::refuseDelete('The default password policy cannot be deleted.');
        }
        if ($this->isAssigned($dn)) {
            self::refuseDelete(sprintf(
                'The password policy is still assigned. Reassign the entries whose %s names it first.',
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
            ));
        }
    }

    private function isDefault(Dn $dn): bool
    {
        $settings = $this->storage->find(ConfigDn::Password->dn()->normalize());
        $default = $settings === null
            ? null
            : self::defaultOf($settings);

        return $default !== null && $default->equals($dn);
    }

    /**
     * Read within the delete's own transaction, which holds the policy locked against a link being added to it.
     */
    private function isAssigned(Dn $dn): bool
    {
        $options = new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(''),
                subtree: true,
            ),
            filter: new EqualityFilter(
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
                $dn->normalizedString(),
            ),
            projection: new EntryProjection([strtolower(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY)]),
        );

        // Storage may hand over more than the filter matches, leaving each entry to be judged here.
        foreach ($this->lister->list($options)->entries() as $entry) {
            $assigned = $entry->get(
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
                strict: true,
            )?->firstValue();

            if ($assigned !== null && $dn->equals(new Dn($assigned))) {
                return true;
            }
        }

        return false;
    }

    /**
     * @throws OperationException always
     */
    private static function refuseDelete(string $message): never
    {
        throw new OperationException(
            $message,
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }

    /**
     * A value that names no shared policy protects none, and is refused where it is written.
     */
    private static function defaultOf(Entry $settings): ?Dn
    {
        try {
            return PasswordSection::defaultPolicyOf($settings);
        } catch (InvalidArgumentException) {
            return null;
        }
    }
}

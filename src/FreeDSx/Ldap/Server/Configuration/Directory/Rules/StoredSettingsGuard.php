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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Rules;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AdministratorEntryGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\SharedPolicyGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemaGuard;

/**
 * Whether the stored settings allow an entry to be added, moved or deleted.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredSettingsGuard
{
    public function __construct(
        private SharedEntryRules $sharedEntries,
        private SharedPolicyGuard $policies,
        private AdministratorEntryGuard $administrators,
        private StoredSchemaGuard $schemas,
    ) {}

    /**
     * Takes what an add of the entry must lock before it reads anything.
     */
    public function lockToAdd(Dn $dn): void
    {
        $this->schemas->lockToAdd($dn);
    }

    /**
     * Expects the caller to hold the locks the add needs.
     *
     * @throws OperationException
     */
    public function assertMayAdd(
        Entry $entry,
        WriteContext $context,
    ): void {
        $this->sharedEntries->assertValid($entry);
        $this->schemas->assertAddable($entry);
        $this->administrators->assertMayAdd(
            $entry->getDn(),
            $context,
        );
    }

    /**
     * @throws OperationException
     */
    public function assertMayMove(
        Dn $from,
        Dn $to,
        WriteContext $context,
    ): void {
        $this->administrators->assertMayMove(
            $from,
            $to,
            $context,
        );
    }

    /**
     * Expects the caller to hold the locks the delete needs.
     *
     * @throws OperationException
     */
    public function assertMayDelete(
        Dn $dn,
        WriteContext $context,
    ): void {
        $this->policies->assertDeletable($dn);
        $this->schemas->assertDeletable($dn);
        $this->administrators->assertMayDelete(
            $dn,
            $context,
        );
    }

    /**
     * What a delete of the entry locks before it reads anything.
     *
     * @return list<Dn>
     */
    public function locksToDelete(Dn $dn): array
    {
        return $this->policies->locksToDelete($dn);
    }
}

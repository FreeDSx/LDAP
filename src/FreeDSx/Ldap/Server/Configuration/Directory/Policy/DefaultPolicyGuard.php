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
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;

/**
 * Keeps the default password policy naming an entry that is stored, for use inside the transaction of a write.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DefaultPolicyGuard
{
    public function __construct(
        private ReadEntryInterface $storage,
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
     * @throws OperationException when the entry is the default policy
     */
    public function assertDeletable(Dn $dn): void
    {
        if (!PolicyEntry::isShared($dn)) {
            return;
        }

        $settings = $this->storage->find(ConfigDn::Password->dn()->normalize());
        $default = $settings === null
            ? null
            : self::defaultOf($settings);

        if ($default === null || !$default->equals($dn)) {
            return;
        }

        throw new OperationException(
            'The default password policy cannot be deleted.',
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

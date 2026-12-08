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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Subentry\SubentryPlacementGuard;

use function sprintf;

/**
 * Whether the DIT will have an entry where an operation is about to put one.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryPlacementGuard
{
    public function __construct(
        private ReadEntryInterface $storage,
        private RowLockableInterface $locks,
        private EntryLocator $locator,
        private SubentryPlacementGuard $subentries,
        private AliasResolver $aliases,
        private NamingContextRegistry $namingContexts,
    ) {}

    /**
     * RFC 4512 5: a name outside every naming context the server holds has nowhere to go.
     *
     * @throws OperationException
     */
    public function assertAddContext(Dn $dn): void
    {
        if ($this->namingContexts->contextOf($dn) !== null) {
            return;
        }

        throw new OperationException(
            sprintf(
                'No naming context holds "%s".',
                $dn->toString(),
            ),
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }

    /**
     * RFC 4511 4.9 lets a server refuse a rename that would carry an entry between naming contexts.
     *
     * @throws OperationException
     */
    public function assertMoveContext(
        MoveCommand $command,
        Dn $normOld,
        Dn $normNew,
    ): void {
        $this->assertNotNamingContext($command->dn);
        $from = $this->namingContexts->contextOf($normOld);
        $to = $this->namingContexts->contextOf($normNew);

        if ($from !== null && $to !== null && $from->isRoot($to->suffix())) {
            return;
        }

        throw new OperationException(
            sprintf(
                'Entry "%s" and its new name do not share a naming context.',
                $command->dn->toString(),
            ),
            ResultCode::AFFECTS_MULTIPLE_DSAS,
        );
    }

    /**
     * Expects the add to have passed its naming context check.
     *
     * @throws OperationException
     */
    public function assertAddPlacement(
        Entry $entry,
        Dn $normDn,
        bool $isSystem,
    ): void {
        $this->assertParentExists($normDn);
        $this->assertNotBeneathAlias(
            $normDn->getParent(),
            $isSystem,
        );
        $this->subentries->assertPlacement(
            $entry,
            $normDn,
            $isSystem,
        );
        $this->assertDoesNotExist(
            $normDn,
            $entry->getDn(),
        );
    }

    /**
     * @throws OperationException
     */
    public function assertUpdatePlacement(
        Entry $updated,
        Dn $normDn,
        bool $isSystem,
    ): void {
        $this->subentries->assertAdministrativeRoleRetained(
            $updated,
            $normDn,
            $isSystem,
        );
    }

    /**
     * A naming context's root may go once nothing is stored beneath it; the context itself stays declared.
     *
     * @throws OperationException
     */
    public function assertDeletePlacement(Dn $dn): void
    {
        $this->assertIsLeaf($dn);
    }

    /**
     * A subtree delete takes the subordinates with it: it is held to its base existing and to the naming contexts.
     *
     * @throws OperationException
     */
    public function assertSubtreeDeletePlacement(Dn $dn): void
    {
        // A missing base is answered as missing rather than mistaken for a naming context.
        $this->locator->findOrFail(
            $dn->normalize(),
            new EntryProjection(
                attributes: [],
                linkCap: 0,
            ),
        );
        $this->assertNotNamingContext($dn);
        $this->assertHoldsNoNamingContext($dn);
    }

    /**
     * Expects the move to have passed its naming context check.
     *
     * @param Entry $moved The entry as the command leaves it.
     * @throws OperationException
     */
    public function assertMovePlacement(
        MoveCommand $command,
        Entry $moved,
        Dn $normOld,
        bool $isSystem,
    ): void {
        $normNew = $moved->getDn()->normalize();
        $this->assertNewSuperiorExists($command->newParent);
        $this->assertNotBeneathAlias(
            $command->newParent,
            $isSystem,
        );
        $this->assertNotIntoOwnSubtree(
            $command->dn,
            $command->newParent,
        );

        // Respelling the RDN resolves to the entry being renamed, which is not a collision with another one.
        if ($normNew->toString() !== $normOld->toString()) {
            $this->assertTargetIsFree(
                $normNew,
                $moved->getDn(),
            );
        }

        $this->subentries->assertPlacement(
            $moved,
            $normNew,
            $isSystem,
        );
    }

    /**
     * A naming context's root is the one entry stored without a parent.
     *
     * @throws OperationException
     */
    private function assertParentExists(Dn $dn): void
    {
        if ($this->namingContexts->isRoot($dn)) {
            return;
        }
        $parent = $dn->getParent();

        if ($parent !== null && $this->locks->lockForReference($parent)) {
            return;
        }

        $this->locator->throwNoSuchObject($parent ?? $dn);
    }

    /**
     * A single-RDN superior is held to this too, so a move cannot strand the entry under a DN that holds nothing.
     *
     * Note: The RootDSE is never stored, and whether an entry may sit beneath it is settled before this runs.
     *
     * @throws OperationException
     */
    private function assertNewSuperiorExists(?Dn $newParent): void
    {
        if ($newParent === null || $newParent->isRootDse()) {
            return;
        }
        if (!$this->locks->lockForReference($newParent->normalize())) {
            $this->locator->throwNoSuchObject($newParent);
        }
    }

    /**
     * RFC 4512 2.6: an alias is always a leaf, and RFC 4511 forbids dereferencing it to place the entry elsewhere.
     *
     * @throws OperationException
     */
    private function assertNotBeneathAlias(
        ?Dn $parent,
        bool $isSystem,
    ): void {
        // Server-initiated writes replay a placement the provider already accepted.
        if ($isSystem || $parent === null || $parent->isRootDse()) {
            return;
        }

        $parentEntry = $this->storage->find($parent->normalize());

        // A missing parent is reported by the existence check, which resolves the matched DN.
        if ($parentEntry === null || !$this->aliases->isAlias($parentEntry)) {
            return;
        }

        throw new OperationException(
            'An entry cannot be placed beneath an alias.',
            ResultCode::ALIAS_PROBLEM,
            null,
            $parentEntry->getDn(),
        );
    }

    /**
     * @throws OperationException
     */
    private function assertIsLeaf(Dn $dn): void
    {
        if (!$this->storage->hasChildren($dn->normalize())) {
            return;
        }

        throw new OperationException(
            sprintf(
                'Entry "%s" has subordinate entries and cannot be deleted.',
                $dn->toString(),
            ),
            ResultCode::NOT_ALLOWED_ON_NON_LEAF,
        );
    }

    /**
     * @throws OperationException
     */
    private function assertNotNamingContext(Dn $dn): void
    {
        if (!$this->namingContexts->isRoot($dn)) {
            return;
        }

        throw new OperationException(
            sprintf(
                'Entry "%s" is a naming context and cannot be renamed or deleted with its subtree.',
                $dn->toString(),
            ),
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }

    /**
     * Entries stored before their suffix was declared may sit above a declared root.
     *
     * @throws OperationException
     */
    private function assertHoldsNoNamingContext(Dn $dn): void
    {
        foreach ($this->namingContexts->userSuffixes() as $suffix) {
            if (!$suffix->isDescendantOf($dn)) {
                continue;
            }

            throw new OperationException(
                sprintf(
                    'Entry "%s" holds the naming context "%s" and cannot be deleted.',
                    $dn->toString(),
                    $suffix->toString(),
                ),
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }
    }

    /**
     * @throws OperationException
     */
    private function assertDoesNotExist(
        Dn $normDn,
        Dn $dn,
    ): void {
        if (!$this->storage->exists($normDn)) {
            return;
        }

        $this->locator->throwEntryAlreadyExists($dn);
    }

    /**
     * The target must hold no entry, and nothing may already sit beneath it.
     *
     * @throws OperationException
     */
    private function assertTargetIsFree(
        Dn $normNew,
        Dn $newDn,
    ): void {
        // A bulk load may leave an entry whose parent is absent, so the target can hold subordinates yet not exist.
        if (!$this->storage->exists($normNew) && !$this->storage->hasChildren($normNew)) {
            return;
        }

        $this->locator->throwEntryAlreadyExists($newDn);
    }

    /**
     * @throws OperationException
     */
    private function assertNotIntoOwnSubtree(
        Dn $dn,
        ?Dn $newParent,
    ): void {
        // Also what keeps the storage suffix rewrite well defined, so this is more than a sanity check.
        if ($newParent === null || !$newParent->normalize()->isDescendantOf($dn->normalize())) {
            return;
        }

        throw new OperationException(
            sprintf(
                'Entry "%s" cannot be moved beneath itself.',
                $dn->toString(),
            ),
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }
}

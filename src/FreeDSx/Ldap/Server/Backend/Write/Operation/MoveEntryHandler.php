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
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\SubtreeMoveRecorder;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\StoredSettingsGuard;

/**
 * Renames an entry, carrying whatever sits beneath it along with it.
 *
 * The containers an entry leaves and arrives in are gated by the relocation rules the middleware consults.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MoveEntryHandler
{
    public function __construct(
        private WriteEntryInterface $storage,
        private LockedEntryAccess $locked,
        private EntryMutation $mutation,
        private EntryPlacementGuard $placement,
        private StoredSettingsGuard $settings,
        private LinkedAttributes $linked,
        private EntryLocator $locator,
        private ?SubtreeMoveRecorder $moveRecorder = null,
    ) {}

    /**
     * @throws OperationException
     */
    public function handle(
        MoveCommand $command,
        WriteContext $context,
    ): void {
        $normOld = $command->dn->normalize();

        // Only the moved entry is locked; the destination is held by the unique key the rename and store land on.
        $this->locked->withEntry(
            $normOld,
            $context,
            function (Entry $current) use ($command, $context, $normOld): void {
                // Answered ahead of the schema: a schema error is no answer for a move the server could never make.
                $this->placement->assertMoveContext(
                    $command,
                    $normOld,
                    $command->newDnOf($current->getDn())->normalize(),
                );
                $newEntry = $this->mutation->forMove(
                    $current,
                    $command,
                    $context,
                );
                $this->placement->assertMovePlacement(
                    $command,
                    $newEntry,
                    $normOld,
                    $context->isSystem(),
                );
                $this->settings->assertMayMove(
                    $command->dn,
                    $newEntry->getDn(),
                    $context,
                );

                $normNew = $newEntry->getDn()->normalize();
                // Re-keyed before the base is stored, so the upsert lands on the moved row rather than inserting a second.
                if ($normNew->toString() !== $normOld->toString()) {
                    $this->storage->renameSubtree(
                        $normOld,
                        $newEntry->getDn(),
                    );
                }

                // Links follow the rename by entry, so only the values the RDN change adds or removes are written.
                $this->storage->store(
                    $newEntry,
                    links: LinkDelta::between(
                        $this->linked->valuesOf($current),
                        $this->linked->valuesOf($newEntry),
                        $this->linked,
                    ),
                );
                $this->capturePostRead(
                    $newEntry->getDn(),
                    $context,
                );
                $this->moveRecorder?->record(
                    $context,
                    $newEntry,
                    $command->dn,
                    $normOld,
                    $normNew,
                );
            },
        );
    }

    /**
     * Keeps the entry as stored after the move for a Post-Read (RFC 4527 §3.2).
     *
     * @throws OperationException
     */
    private function capturePostRead(
        Dn $dn,
        WriteContext $context,
    ): void {
        $evaluator = $context->controlEvaluator();

        if ($evaluator === null || !$evaluator->readsResult()) {
            return;
        }

        $evaluator->captureResult($this->locator->findOrFail(
            $dn,
            new EntryProjection(linkCap: null),
        ));
    }
}

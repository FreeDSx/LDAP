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

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\EntryUpdateTarget;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteUpdateTargetInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\UnrecordedChanges;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;

/**
 * Stores the entry a write leaves behind: built inside the transaction, held to its references, answered for once stored.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class TransactionalEntryWrite
{
    public function __construct(
        private WriteEntryInterface $writes,
        private LockedEntryAccess $locked,
        private ReferenceGuard $references,
        private AddedLinkGuard $addedLinks,
        private ChangeRecorderInterface $changeRecorder = new UnrecordedChanges(),
    ) {}

    /**
     * Opens the transaction the entry is built and added in.
     *
     * @param Closure(): Entry $produce Runs inside the transaction, so a reissued attempt builds the entry again.
     *
     * @throws OperationException
     */
    public function add(
        Dn $dn,
        WriteContext $context,
        Closure $produce,
    ): Entry {
        return $this->locked->withNewEntry(
            $dn,
            $context,
            function () use ($produce, $context): Entry {
                $entry = $produce();

                $this->addedLinks->assertAddable(
                    $entry,
                    $context,
                );
                $this->writes->insert($entry);
                $this->resolved($entry, $context);
                $context->controlEvaluator()?->captureResult($entry);

                // Journaled within the same transaction, so a record can never outlive the write it describes.
                $this->changeRecorder->recordAdd(
                    $entry,
                    $context,
                );

                return $entry;
            },
        );
    }

    /**
     * Stores the entry a modify leaves behind, with the target locked and loaded for the producer to work from.
     *
     * @param EntryProjection $projection What of the target the producer needs loaded.
     * @param Closure(Entry): ?ModifiedEntry $produce Answers null when the change turns out to be nothing to write.
     *
     * @return ?Entry what was stored, or null when the producer had nothing to write
     *
     * @throws OperationException when nothing is stored at the DN
     */
    public function update(
        Dn $dn,
        EntryProjection $projection,
        WriteContext $context,
        Closure $produce,
    ): ?Entry {
        return $this->committed(
            $context,
            $this->locked->withUpdateTarget(
                $dn,
                $context,
                function (EntryUpdateTarget $target) use ($produce, $context): ?Entry {
                    $context->updateCapture()?->found($target->entry);
                    $modified = $produce($target->entry->makeCopy());

                    return $modified === null
                        ? null
                        : $this->stored(
                            $modified->entry,
                            $modified->links,
                            $context,
                            $target,
                        );
                },
                $projection,
            ),
        );
    }

    /**
     * The same for a write the server raised itself, where an entry that is gone is an answer rather than a failure.
     *
     * @param Closure(Entry): ?Entry $produce
     *
     * @throws OperationException
     */
    public function updateIfPresent(
        Dn $dn,
        WriteContext $context,
        Closure $produce,
    ): ?Entry {
        return $this->committed(
            $context,
            $this->locked->withUpdateTargetIfPresent(
                $dn,
                function (EntryUpdateTarget $target) use ($produce, $context): ?Entry {
                    $context->updateCapture()?->found($target->entry);

                    return $this->stored(
                        $produce($target->entry->makeCopy()),
                        LinkDelta::untouched(),
                        $context,
                        $target,
                    );
                },
            ),
        );
    }

    /**
     * Removes the entry with it locked, so what is journaled is what was actually taken away.
     *
     * @param Closure(Entry): void $check Runs with the target loaded, to refuse the removal before it happens.
     * @param list<Dn> $alsoLocked What the check reads, locked with the entry before anything is read.
     *
     * @throws OperationException
     */
    public function delete(
        Dn $dn,
        WriteContext $context,
        Closure $check,
        array $alsoLocked = [],
    ): void {
        $this->locked->withEntry(
            $dn,
            $context,
            function (Entry $current) use ($dn, $context, $check): void {
                $check($current);

                $this->writes->remove($dn);
                $this->changeRecorder->recordDeletes(
                    [$current],
                    $context,
                );
            },
            EntryProjection::forRemoval($context->controlEvaluator()?->inspectsEntry() === true),
            $alsoLocked,
        );
    }

    /**
     * @throws OperationException
     */
    private function stored(
        ?Entry $entry,
        LinkDelta $links,
        WriteContext $context,
        EntryUpdateTarget $target,
    ): ?Entry {
        if ($entry === null) {
            return null;
        }
        $this->addedLinks->assertLinkable(
            $target->entry,
            $entry,
            $links,
            $context,
        );

        if ($this->persist($entry, $links, $target)) {
            $this->resolved(
                $entry,
                $context,
            );
        }
        $context->controlEvaluator()?->captureResult($entry);
        $context->updateCapture()?->stored($entry);

        $this->changeRecorder->recordModify(
            $entry,
            $context,
        );

        return $entry;
    }

    private function persist(
        Entry $entry,
        LinkDelta $links,
        EntryUpdateTarget $target,
    ): bool {
        if ($this->writes instanceof WriteUpdateTargetInterface) {
            return $this->writes->storeUpdate(
                $target,
                $entry,
                $links,
            );
        }

        $this->writes->store(
            $entry,
            links: $links,
        );

        return !$links->isUntouched();
    }

    /**
     * The committed attempt's entry, clearing what an earlier reissued attempt captured when this one stored nothing.
     */
    private function committed(
        WriteContext $context,
        ?Entry $stored,
    ): ?Entry {
        if ($stored === null) {
            $context->updateCapture()?->clear();
        }

        return $stored;
    }

    /**
     * @throws OperationException when a value of the entry names an entry the directory does not hold
     */
    private function resolved(
        Entry $entry,
        WriteContext $context,
    ): void {
        $this->references->assertResolved(
            $entry->getDn(),
            $context,
        );
    }
}

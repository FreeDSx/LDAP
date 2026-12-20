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

namespace FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\ReadDeadline;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResult;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultProjector;
use Generator;

use function array_pop;
use function array_push;
use function array_reverse;

/**
 * Reads the journal changes a sync is sent as results, each entry once and after the entries it needs.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncChanges
{
    public function __construct(
        private ReadEntryInterface $entries,
        private SyncResultProjector $projector,
        private ChangeStream $stream,
        private LinkedAttributes $linked,
    ) {}

    /**
     * The net effect of journal changes after one sequence and through another, sent in a refresh.
     *
     * @param int $throughSeq The seq the cookie sent after these results claims.
     * @param ReadDeadline|null $deadline The time every journal record must be read by, checked on each one.
     * @return iterable<SyncResult>
     *
     * @throws JournalLapsedException
     * @throws OperationException
     * @throws OperationSignalledException
     */
    public function since(
        int $sinceSeq,
        int $throughSeq,
        SyncQuery $query,
        ?ReadDeadline $deadline = null,
    ): iterable {
        $guard = new SyncReadGuard(
            $query->cancellation,
            $deadline,
        );
        $window = $this->windowOf(
            $sinceSeq,
            $throughSeq,
            $query,
            true,
            $guard,
        );

        yield from $this->journaled(
            $sinceSeq,
            $throughSeq,
            $query,
            $window,
            $guard,
        );
    }

    /**
     * The persisted changes in the seq range, then each entry given that they did not send, as it stands now.
     *
     * @param list<string> $resent The entryUUIDs to send again, whose groups changed with no change to them.
     * @return iterable<SyncResult>
     *
     * @throws JournalLapsedException
     * @throws OperationException
     * @throws OperationSignalledException
     */
    public function persisted(
        int $sinceSeq,
        int $throughSeq,
        SyncQuery $query,
        array $resent,
    ): iterable {
        $guard = new SyncReadGuard($query->cancellation);
        $window = $this->windowOf(
            $sinceSeq,
            $throughSeq,
            $query,
            false,
            $guard,
        );

        yield from $this->journaled(
            $sinceSeq,
            $throughSeq,
            $query,
            $window,
            $guard,
        );

        foreach ($resent as $entryUuid) {
            yield from $this->afterDependencies(
                $entryUuid,
                $window,
                $query,
            );
        }
    }

    /**
     * @return Generator<SyncResult>
     *
     * @throws JournalLapsedException
     * @throws OperationException
     * @throws OperationSignalledException
     */
    private function journaled(
        int $sinceSeq,
        int $throughSeq,
        SyncQuery $query,
        ChangeWindow $window,
        SyncReadGuard $guard,
    ): Generator {
        $records = $this->stream->since(
            $sinceSeq,
            $query->scope,
            $throughSeq,
            $guard,
        );

        foreach ($records as $record) {
            $change = $record->change;

            if (!$window->isLatest($record) || $window->wasSent($change->entryUuid)) {
                continue;
            }

            $results = $this->resultsFor(
                $change,
                $window,
                $query,
            );

            foreach ($results as $result) {
                yield $result;
            }
        }
    }

    /**
     * @throws JournalLapsedException
     * @throws OperationException
     */
    private function windowOf(
        int $sinceSeq,
        int $throughSeq,
        SyncQuery $query,
        bool $refresh,
        SyncReadGuard $guard,
    ): ChangeWindow {
        $window = new ChangeWindow(
            $query->scope,
            fn(Dn $dn): bool => $this->projector->isVisibleAt(
                $query->audience->token,
                $dn,
            ),
            $refresh,
        );

        $records = $this->stream->since(
            $sinceSeq,
            $query->scope,
            $throughSeq,
            $guard,
        );

        foreach ($records as $record) {
            $window->record($record);
        }

        return $window;
    }

    /**
     * @return iterable<SyncResult>
     */
    private function resultsFor(
        PendingChange $change,
        ChangeWindow $window,
        SyncQuery $query,
    ): iterable {
        if ($change->changeType !== ChangeType::Delete) {
            return $this->afterDependencies(
                $change->entryUuid,
                $window,
                $query,
            );
        }

        $result = $this->projector->projectDeleted(
            $change,
            $window->lastVisible($change->entryUuid),
            $window->hasEarlierChange($change->entryUuid),
            $query->request,
            $query->audience,
        );

        return $result === null
            ? []
            : [$result];
    }

    /**
     * The entry's result, preceded by those of the unsent window entries it depends on, each sent once.
     *
     * @return Generator<SyncResult>
     */
    private function afterDependencies(
        string $entryUuid,
        ChangeWindow $window,
        SyncQuery $query,
    ): Generator {
        $pending = [$entryUuid];

        // A result waits on the stack beneath the entries it depends on, which are sent first.
        while (($next = array_pop($pending)) !== null) {
            if ($next instanceof SyncResult) {
                $window->release();

                yield $next;

                continue;
            }

            array_push(
                $pending,
                ...$this->visit(
                    $next,
                    $window,
                    $query,
                ),
            );
        }
    }

    /**
     * The entry's result followed by the unsent window entries it depends on, or nothing when it was read already.
     *
     * @return list<SyncResult|string>
     */
    private function visit(
        string $entryUuid,
        ChangeWindow $window,
        SyncQuery $query,
    ): array {
        if ($window->wasSent($entryUuid)) {
            return [];
        }
        $window->markSent($entryUuid);

        $result = $this->fetchAndProject(
            $entryUuid,
            $window,
            $query,
        );

        if ($result === null) {
            return [];
        }
        // Awaited before its own links are read, which can lead back beneath it.
        $window->await($entryUuid);

        return [
            $result,
            ...array_reverse($this->dependenciesOf(
                $result,
                $window,
            )),
        ];
    }

    /**
     * The unsent window entries now holding the parent DN an entry is sent under or a DN its links name.
     *
     * @return list<string>
     */
    private function dependenciesOf(
        SyncResult $result,
        ChangeWindow $window,
    ): array {
        if ($result->control->isDelete() || !$window->hasUnsentHolders()) {
            return [];
        }
        $dependencies = [];

        foreach ($this->namesNeededBy($result->entry->getEntry()) as $dn) {
            $holder = $window->unsentHolderOf($dn);

            if ($holder !== null) {
                $dependencies[] = $holder;
            }
        }

        return $dependencies;
    }

    /**
     * The DNs a consumer must hold before it can store the entry: its parent and those its links name.
     *
     * @return Generator<string>
     */
    private function namesNeededBy(Entry $entry): Generator
    {
        $parent = Dn::canonicalParent($entry->getDn()->normalizedString());

        if ($parent !== '') {
            yield $parent;
        }

        foreach ($this->linked->valuesOf($entry) as $name => $values) {
            foreach ($values as $value) {
                yield $this->linked->targetOf(
                    $name,
                    $value,
                )->name;
            }
        }
    }

    /**
     * Read by entryUUID to reach the entry the change is about, judged against the content where it lives now.
     */
    private function fetchAndProject(
        string $entryUuid,
        ChangeWindow $window,
        SyncQuery $query,
    ): ?SyncResult {
        $lastVisible = $window->lastVisible($entryUuid);
        $entry = $this->entries->findByUuid(
            $entryUuid,
            $this->projector->fetchProjectionFor($query->request),
        );

        // Deleted since, and announced now because a later delete judged by its pre-image alone could be withheld.
        if ($entry === null) {
            return $this->projector->projectLeft(
                $entryUuid,
                $lastVisible,
            );
        }

        // RFC 4533 §4.1 wants an entry that left the content deleted rather than sent from where it went.
        if (!$query->scope->contains($entry->getDn())) {
            return $this->projector->projectLeft(
                $entryUuid,
                $lastVisible,
            );
        }

        return $this->projector->projectFetched(
            $entry,
            $entryUuid,
            $window->isSentAsAdd($entryUuid),
            $lastVisible,
            $query->request,
            $query->audience,
        );
    }
}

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
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeScope;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Token\TokenInterface;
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
     * The net effect of journal changes after one sequence and through another, each sent after the entries it needs.
     *
     * @param int $throughSeq The seq the cookie sent after these results claims.
     * @param bool $refresh Whether the changes are sent in a refresh, rather than as persisted changes.
     * @return iterable<SyncResult>
     *
     * @throws JournalLapsedException
     */
    public function since(
        int $sinceSeq,
        int $throughSeq,
        ChangeScope $scope,
        SearchRequest $request,
        TokenInterface $token,
        bool $refresh,
    ): iterable {
        $window = $this->windowOf(
            $sinceSeq,
            $throughSeq,
            $scope,
            $token,
            $refresh,
        );

        $records = $this->stream->since(
            $sinceSeq,
            $scope,
            $throughSeq,
        );

        foreach ($records as $record) {
            $change = $record->change;

            if (!$window->isLatest($record) || $window->wasSent($change->entryUuid)) {
                continue;
            }

            $results = $this->resultsFor(
                $change,
                $window,
                $scope,
                $request,
                $token,
            );

            foreach ($results as $result) {
                yield $result;
            }
        }
    }

    /**
     * @throws JournalLapsedException
     */
    private function windowOf(
        int $sinceSeq,
        int $throughSeq,
        ChangeScope $scope,
        TokenInterface $token,
        bool $refresh,
    ): ChangeWindow {
        $window = new ChangeWindow(
            $scope,
            fn(Dn $dn): bool => $this->projector->isVisibleAt(
                $token,
                $dn,
            ),
            $refresh,
        );

        $records = $this->stream->since(
            $sinceSeq,
            $scope,
            $throughSeq,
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
        ChangeScope $scope,
        SearchRequest $request,
        TokenInterface $token,
    ): iterable {
        if ($change->changeType !== ChangeType::Delete) {
            return $this->afterDependencies(
                $change->entryUuid,
                $window,
                $scope,
                $request,
                $token,
            );
        }

        $result = $this->projector->projectDeleted(
            $change,
            $window->lastVisible($change->entryUuid),
            $window->hasEarlierChange($change->entryUuid),
            $request,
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
        ChangeScope $scope,
        SearchRequest $request,
        TokenInterface $token,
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
                    $scope,
                    $request,
                    $token,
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
        ChangeScope $scope,
        SearchRequest $request,
        TokenInterface $token,
    ): array {
        if ($window->wasSent($entryUuid)) {
            return [];
        }
        $window->markSent($entryUuid);

        $result = $this->fetchAndProject(
            $entryUuid,
            $window,
            $scope,
            $request,
            $token,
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
        ChangeScope $scope,
        SearchRequest $request,
        TokenInterface $token,
    ): ?SyncResult {
        $lastVisible = $window->lastVisible($entryUuid);
        $entry = $this->entries->findByUuid(
            $entryUuid,
            $this->projector->fetchProjectionFor($request),
        );

        // Deleted since, and announced now because a later delete judged by its pre-image alone could be withheld.
        if ($entry === null) {
            return $this->projector->projectLeft(
                $entryUuid,
                $lastVisible,
            );
        }

        // RFC 4533 §4.1 wants an entry that left the content deleted rather than sent from where it went.
        if (!$scope->contains($entry->getDn())) {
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
            $request,
            $token,
        );
    }
}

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

namespace FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeReadGuardInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

/**
 * Tells whether the journal changed a group deciding a node's credentials.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class GroupWatch
{
    public function __construct(
        private readonly GroupClosureInterface $closure,
        private readonly ChangeStream $stream,
        private readonly LinkedAttributes $linked,
        private readonly AttributeTypeSpelling $spelling,
    ) {}

    /**
     * Reads the groups, marked with the journal head taken after them.
     *
     * @param bool $withMembers Whether to also read who is in them.
     *
     * @throws OperationException
     */
    public function watch(
        CredentialPolicy $policy,
        Dn $base,
        bool $withMembers,
    ): WatchedGroups {
        $watched = $this->closure->close(
            $policy,
            $base,
            $withMembers,
        );

        return $watched->withClosedThrough($this->stream->head()->seq);
    }

    /**
     * Whether a change in the seq range touched a watched group or a named DN.
     *
     * @throws JournalLapsedException
     * @throws OperationSignalledException
     * @throws OperationException
     */
    public function isTouched(
        WatchedGroups $watched,
        int $afterSeq,
        int $throughSeq,
        ChangeReadGuardInterface $guard,
    ): bool {
        if ($watched->isEmpty()) {
            return false;
        }
        $records = $this->stream->since(
            $afterSeq,
            null,
            $throughSeq,
            $guard,
        );

        foreach ($records as $record) {
            $isTouched = $this->touches(
                $watched,
                $record,
            );

            if ($isTouched) {
                return true;
            }
        }

        return false;
    }

    private function touches(
        WatchedGroups $watched,
        ChangeRecord $record,
    ): bool {
        $change = $record->change;

        if ($watched->isWatched($change->entryUuid)) {
            return true;
        }
        $isArrival = $change->changeType === ChangeType::Add || $change->changeType === ChangeType::ModRdn;

        if ($watched->joinsOnArrival && $isArrival) {
            return true;
        }

        return match ($change->changeType) {
            ChangeType::Modify => false,
            ChangeType::Add => $watched->isNamed($this->spelling->dn($change->dn)),
            ChangeType::ModRdn => $this->movesNamed(
                $watched,
                $change,
            ),
            ChangeType::Delete => $this->movesNamed(
                $watched,
                $change,
            ) || $this->deletesUnwatchedGroup(
                $watched,
                $record,
            ),
        };
    }

    /**
     * A rename or delete at or above a named DN.
     */
    private function movesNamed(
        WatchedGroups $watched,
        PendingChange $change,
    ): bool {
        if ($watched->isNamedWithin($this->spelling->dn($change->dn))) {
            return true;
        }

        return $change->previousDn !== null
            && $watched->isNamedWithin($this->spelling->dn($change->previousDn));
    }

    /**
     * A group deleted before the groups were read is missing from them.
     */
    private function deletesUnwatchedGroup(
        WatchedGroups $watched,
        ChangeRecord $record,
    ): bool {
        $preImage = $record->change->preImage;

        if ($record->seq > $watched->closedThrough || $preImage === null) {
            return false;
        }

        return $this->isGroup(
            $preImage,
            $watched->nestedBy,
        );
    }

    /**
     * Judged by class, as a pre-image may hold no member values.
     *
     * @param list<string> $nestedBy The member attributes groups are nested through.
     */
    private function isGroup(
        Entry $entry,
        array $nestedBy,
    ): bool {
        foreach ($nestedBy as $attribute) {
            $isGroup = $this->linked->isBacklinkedBy(
                $entry,
                $attribute,
            );

            if ($isGroup) {
                return true;
            }
        }

        return false;
    }
}

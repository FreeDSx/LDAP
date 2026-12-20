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

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\GroupSubjectInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use Generator;
use Throwable;

use function array_chunk;
use function array_map;
use function array_values;
use function strtolower;

/**
 * Finds a policy's groups and those nested in them, one level per search.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class GroupClosure implements GroupClosureInterface
{
    private const MEMBER_ATTRIBUTE = 'member';

    /**
     * Groups per search, keeping the filter within what a store can translate.
     */
    private const CHUNK = 100;

    public function __construct(
        private readonly ReadBackendInterface $backend,
        private readonly ReloadableAccessControl $accessControl,
        private readonly LinkedAttributes $linked,
        private readonly AttributeTypeSpelling $spelling,
    ) {}

    public function close(
        CredentialPolicy $policy,
        Dn $base,
    ): WatchedGroups {
        $base = $this->spelling->dn($base);
        $named = [];
        $roots = [];

        foreach ([...$policy->denyGroups, ...$policy->allowGroups] as $group) {
            $group = $this->spelling->dn($group);

            // A group outside the sync base never resolves.
            if ($group->isDescendantOf($base)) {
                $named[] = $group;
                $roots[self::MEMBER_ATTRIBUTE][] = $group;
            }
        }
        foreach ([...$policy->denySubtrees, ...$policy->allowSubtrees] as $subtree) {
            $subtree = $this->spelling->dn($subtree);

            if ($subtree->isDescendantOf($base) && !$subtree->equals($base)) {
                $named[] = $subtree;
            }
        }
        foreach ($this->administratorGroups() as $subject) {
            $group = $this->spelling->dn($subject->groupDn());
            $named[] = $group;
            $roots[Attribute::normalizeName($subject->memberAttribute())][] = $group;
        }

        return $this->closeOver(
            $roots,
            $named,
        );
    }

    /**
     * @param array<string, list<Dn>> $roots The groups to start from, by the attribute followed.
     * @param list<Dn> $named The names the policy gives.
     *
     * @throws OperationException
     */
    private function closeOver(
        array $roots,
        array $named,
    ): WatchedGroups {
        $uuids = [];
        $nestedBy = [];

        foreach ($roots as $attribute => $groups) {
            $backlink = $this->linked->backlinks()->reversing($attribute)[0] ?? null;

            if ($backlink !== null) {
                $nestedBy[] = $attribute;
            }

            $uuids += $this->groupsOf(
                $groups,
                $attribute,
                $backlink,
            );
        }

        return new WatchedGroups(
            $uuids,
            $named,
            $nestedBy,
        );
    }

    /**
     * Each group is followed once, which ends a cycle.
     *
     * @param list<Dn> $roots The groups to start from.
     * @return array<string, true>
     *
     * @throws OperationException
     */
    private function groupsOf(
        array $roots,
        string $attribute,
        ?string $backlink,
    ): array {
        $found = $this->read($roots);
        $classes = $this->linked->holderClassesOf($attribute);

        if ($backlink === null || $classes === []) {
            return self::uuidsOf($found);
        }
        $level = $found;

        while ($level !== []) {
            $next = [];

            $chunks = array_chunk(
                self::dnsOf($level),
                self::CHUNK,
            );

            foreach ($chunks as $groups) {
                $nested = $this->nestedIn(
                    $groups,
                    $backlink,
                    $classes,
                );

                foreach ($nested as $entry) {
                    $name = $entry->getDn()->normalizedString();

                    if (!isset($found[$name])) {
                        $found[$name] = $entry;
                        $next[$name] = $entry;
                    }
                }
            }
            $level = $next;
        }

        return self::uuidsOf($found);
    }

    /**
     * @param list<Dn> $groups The groups to read, of which a missing one is left out.
     * @return array<string, Entry>
     *
     * @throws OperationException
     */
    private function read(array $groups): array
    {
        $entries = [];

        foreach ($groups as $group) {
            $entry = $this->backend->get(
                $group,
                new EntryProjection(
                    [strtolower(AttributeTypeOid::NAME_ENTRY_UUID)],
                    0,
                ),
            );

            if ($entry !== null) {
                $entries[$entry->getDn()->normalizedString()] = $entry;
            }
        }

        return $entries;
    }

    /**
     * @param array<string, Entry> $entries
     * @return list<Dn>
     */
    private static function dnsOf(array $entries): array
    {
        return array_map(
            static fn(Entry $entry): Dn => $entry->getDn(),
            array_values($entries),
        );
    }

    /**
     * @param array<string, Entry> $entries
     * @return array<string, true>
     */
    private static function uuidsOf(array $entries): array
    {
        $uuids = [];

        foreach ($entries as $entry) {
            $uuid = $entry->getUuid();

            if ($uuid !== null) {
                $uuids[$uuid] = true;
            }
        }

        return $uuids;
    }

    /**
     * Limited to classes holding the member attribute, as only a group nests further.
     *
     * @param list<Dn> $groups The groups whose nested groups are found.
     * @param list<string>|null $classes The classes a group may have, or null for any.
     * @return Generator<Entry>
     *
     * @throws OperationException
     */
    private function nestedIn(
        array $groups,
        string $backlink,
        ?array $classes,
    ): Generator {
        $filter = Filters::or(...array_map(
            static fn(Dn $group): FilterInterface => Filters::equal(
                $backlink,
                $group->toString(),
            ),
            $groups,
        ));

        if ($classes !== null) {
            $filter = Filters::and(
                Filters::or(...array_map(
                    static fn(string $class): FilterInterface => Filters::equal(
                        AttributeTypeOid::NAME_OBJECT_CLASS,
                        $class,
                    ),
                    $classes,
                )),
                $filter,
            );
        }
        $request = (new SearchRequest(
            $filter,
            AttributeTypeOid::NAME_ENTRY_UUID,
        ))
            ->base('')
            ->useSubtreeScope();

        // An internal read, exempt from client search limits.
        yield from $this->backend->search(
            $request,
            SubentryVisibility::All,
            new ControlBag(),
            new SearchReadOptions(
                limits: new SearchLimits(
                    maxSearchSize: 0,
                    maxSearchTimeLimit: 0,
                    maxSearchLookthrough: 0,
                    maxLinkedValues: 0,
                ),
                withDerived: false,
            ),
        )->entries();
    }

    /**
     * Access control that lists no administrators has none to follow.
     *
     * @return list<GroupSubjectInterface>
     */
    private function administratorGroups(): array
    {
        try {
            $administrators = $this->accessControl->administrators();
        } catch (Throwable) {
            return [];
        }
        $groups = [];

        foreach ($administrators as $subject) {
            if ($subject instanceof GroupSubjectInterface) {
                $groups[] = $subject;
            }
        }

        return $groups;
    }
}

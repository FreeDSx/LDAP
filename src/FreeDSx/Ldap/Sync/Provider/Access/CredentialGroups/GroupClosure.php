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
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Matching\NameAndOptionalUid;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\GroupSubjectInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialMemberSets;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\LinkReach;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\LinkReachInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\NoOperationSignal;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use Generator;

use function array_chunk;
use function array_fill_keys;
use function array_keys;
use function array_map;
use function array_unique;
use function array_values;
use function strtolower;

/**
 * Finds a policy's groups and those nested in them, and optionally who is in them.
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
        private readonly ReferenceIntegrityInterface $references,
        private readonly LinkReachInterface $reach,
    ) {}

    public function close(
        CredentialPolicy $policy,
        Dn $base,
        bool $withMembers,
        OperationSignalInterface $signal = new NoOperationSignal(),
    ): WatchedGroups {
        $base = $this->spelling->dn($base);
        $denied = $this->policyRoots(
            $policy->denyGroups,
            $base,
        );
        $allowed = $this->policyRoots(
            $policy->allowGroups,
            $base,
        );
        $administrators = $this->administratorRoots();
        $named = [];

        foreach ([...$denied, ...$allowed, ...$administrators] as [$group]) {
            $named[] = $group;
        }
        foreach ([...$policy->denySubtrees, ...$policy->allowSubtrees] as $subtree) {
            $subtree = $this->spelling->dn($subtree);

            if ($subtree->isDescendantOf($base) && !$subtree->equals($base)) {
                $named[] = $subtree;
            }
        }

        $roles = array_map(
            fn(array $roots): ClosedRole => $this->closeRole(
                $roots,
                $withMembers,
                $signal,
            ),
            [
                $denied,
                $allowed,
                $administrators,
            ],
        );

        return $this->watched(
            $roles,
            $named,
            $withMembers,
        );
    }

    /**
     * @param array{0: ClosedRole, 1: ClosedRole, 2: ClosedRole} $roles The deny, allow and administrators groups.
     * @param list<Dn> $named The names the policy gives.
     *
     * @throws OperationException
     */
    private function watched(
        array $roles,
        array $named,
        bool $withMembers,
    ): WatchedGroups {
        [$denied, $allowed, $administrators] = $roles;
        $groups = $denied->groups + $allowed->groups + $administrators->groups;
        $hasParked = $denied->hasParked || $allowed->hasParked || $administrators->hasParked;

        return new WatchedGroups(
            $groups,
            $named,
            array_values(array_unique([
                ...$denied->nestedBy,
                ...$allowed->nestedBy,
                ...$administrators->nestedBy,
            ])),
            $withMembers
                ? new CredentialMemberSets(
                    $denied->members,
                    $allowed->members,
                    $administrators->members,
                )
                : null,
            // A value kept by name, or a parked reference, joins whoever lands at the name.
            $withMembers && $groups !== [] && ($hasParked || $this->references->isBoundByName()),
        );
    }

    /**
     * @param list<Dn> $groups The deny or allow groups the policy names.
     * @return list<array{0: Dn, 1: string}>
     */
    private function policyRoots(
        array $groups,
        Dn $base,
    ): array {
        $roots = [];

        foreach ($groups as $group) {
            $group = $this->spelling->dn($group);

            // A group outside the sync base never resolves.
            if ($group->isDescendantOf($base)) {
                $roots[] = [
                    $group,
                    self::MEMBER_ATTRIBUTE,
                ];
            }
        }

        return $roots;
    }

    /**
     * Access control that lists no administrators has none to follow, and its resolve refuses everyone.
     *
     * @return list<array{0: Dn, 1: string}>
     */
    private function administratorRoots(): array
    {
        try {
            $administrators = $this->accessControl->administrators();
        } catch (SubjectEvaluationException) {
            return [];
        }
        $roots = [];

        foreach ($administrators as $subject) {
            if ($subject instanceof GroupSubjectInterface) {
                $roots[] = [
                    $this->spelling->dn($subject->groupDn()),
                    Attribute::normalizeName($subject->memberAttribute()),
                ];
            }
        }

        return $roots;
    }

    /**
     * @param list<array{0: Dn, 1: string}> $roots The groups the role names, each with the attribute naming members.
     *
     * @throws OperationException
     */
    private function closeRole(
        array $roots,
        bool $withMembers,
        OperationSignalInterface $signal,
    ): ClosedRole {
        $closed = new ClosedRole();

        foreach ($roots as [$dn, $attribute]) {
            $closed = $closed->with($this->closeRoot(
                $dn,
                $attribute,
                $withMembers,
                $signal,
            ));
        }

        return $closed;
    }

    /**
     * @throws OperationException
     */
    private function closeRoot(
        Dn $dn,
        string $attribute,
        bool $withMembers,
        OperationSignalInterface $signal,
    ): ClosedRole {
        $backlink = $this->linked->backlinks()->reversing($attribute)[0] ?? null;
        $nestedBy = $backlink === null ? [] : [$attribute];
        $root = $this->readRoot(
            $dn,
            $attribute,
            $backlink === null && $withMembers,
        );

        if ($root === null) {
            return new ClosedRole(nestedBy: $nestedBy);
        }
        if ($backlink === null) {
            return $withMembers
                ? new ClosedRole(
                    self::uuidsOf([$root]),
                    $this->directMembers(
                        $root,
                        $attribute,
                    ),
                    hasParked: $this->isParked(
                        [$root->getDn()],
                        $attribute,
                    ),
                )
                : new ClosedRole(self::uuidsOf([$root]));
        }
        $isGroup = $this->linked->isBacklinkedBy(
            $root,
            $attribute,
        );

        if (!$isGroup) {
            return new ClosedRole(nestedBy: $nestedBy);
        }

        return $this->nested(
            $root,
            $attribute,
            $backlink,
            $withMembers,
            $signal,
        );
    }

    /**
     * Each group is followed once, which ends a cycle.
     *
     * @throws OperationException
     */
    private function nested(
        Entry $root,
        string $attribute,
        string $backlink,
        bool $withMembers,
        OperationSignalInterface $signal,
    ): ClosedRole {
        $reach = $this->reach->reachedFrom(
            [$root->getDn()],
            $attribute,
        );

        if ($reach !== null) {
            return $this->reached(
                $root,
                $attribute,
                $reach,
                $withMembers,
            );
        }
        $classes = $withMembers ? null : $this->linked->holderClassesOf($attribute);
        $found = [$root->getDn()->normalizedString() => $root];
        $level = $found;
        $members = [];

        while ($level !== [] && $classes !== []) {
            $next = [];
            $chunks = array_chunk(
                self::entryDNs($level),
                self::CHUNK,
            );

            foreach ($chunks as $groups) {
                $entries = $this->search(
                    $groups,
                    $backlink,
                    $classes,
                    $signal,
                );

                foreach ($entries as $entry) {
                    $members += self::uuidsOf([$entry]);
                    $name = $entry->getDn()->normalizedString();
                    $isGroup = $this->linked->isBacklinkedBy(
                        $entry,
                        $attribute,
                    );

                    if ($isGroup && !isset($found[$name])) {
                        $found[$name] = $entry;
                        $next[$name] = $entry;
                    }
                }
            }
            $level = $next;
        }

        if (!$withMembers) {
            return new ClosedRole(
                self::uuidsOf($found),
                nestedBy: [$attribute],
            );
        }

        return new ClosedRole(
            self::uuidsOf($found),
            $members,
            [$attribute],
            $this->isParked(
                self::entryDNs($found),
                $attribute,
            ),
        );
    }

    /**
     * @throws OperationException
     */
    private function reached(
        Entry $root,
        string $attribute,
        LinkReach $reach,
        bool $withMembers,
    ): ClosedRole {
        $groups = self::uuidsOf([$root]) + array_fill_keys(
            array_keys($reach->holders),
            true,
        );

        if (!$withMembers) {
            return new ClosedRole(
                $groups,
                nestedBy: [$attribute],
            );
        }

        return new ClosedRole(
            $groups,
            $reach->entries,
            [$attribute],
            $this->isParked(
                [$root->getDn(), ...array_values($reach->holders)],
                $attribute,
            ),
        );
    }

    /**
     * Whether any of the groups names, under the attribute, an entry that is not stored yet.
     *
     * @param list<Dn> $groups The groups to check.
     */
    private function isParked(
        array $groups,
        string $attribute,
    ): bool {
        // One read answers for every group when nothing at all is parked, the usual case.
        if ($this->references->firstUnresolvedReference() === null) {
            return false;
        }
        $member = new Attribute($attribute);

        foreach ($groups as $group) {
            foreach ($this->references->unresolvedReferences($group) as $name) {
                if ((new Attribute($name))->equals($member)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param bool $withValues Whether to read the group's own values, all that name its members without a back-link.
     *
     * @throws OperationException
     */
    private function readRoot(
        Dn $group,
        string $attribute,
        bool $withValues,
    ): ?Entry {
        $attributes = [
            strtolower(AttributeTypeOid::NAME_ENTRY_UUID),
            strtolower(AttributeTypeOid::NAME_OBJECT_CLASS),
        ];

        if ($withValues) {
            $attributes[] = $attribute;
        }

        return $this->backend->get(
            $group,
            new EntryProjection(
                $attributes,
                $withValues ? null : 0,
            ),
        );
    }

    /**
     * Every description of the attribute counts, as the live check reads tagged values too.
     *
     * @return array<string, true>
     *
     * @throws OperationException
     */
    private function directMembers(
        Entry $group,
        string $attribute,
    ): array {
        $members = [];
        $values = $this->linked->valuesUnder(
            $group,
            $attribute,
        );

        foreach ($values as $value) {
            // A plain name never matches a value carrying a UID.
            if (NameAndOptionalUid::parse($value)->uid !== null) {
                continue;
            }
            $member = $this->backend->get(
                new Dn($value),
                new EntryProjection(
                    [strtolower(AttributeTypeOid::NAME_ENTRY_UUID)],
                    0,
                ),
            );

            if ($member !== null) {
                $members += self::uuidsOf([$member]);
            }
        }

        return $members;
    }

    /**
     * @param array<string, Entry> $entries
     * @return list<Dn>
     */
    private static function entryDNs(array $entries): array
    {
        return array_map(
            static fn(Entry $entry): Dn => $entry->getDn(),
            array_values($entries),
        );
    }

    /**
     * @param array<array-key, Entry> $entries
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
     * @param list<Dn> $groups The groups whose members are found.
     * @param list<string>|null $classes The classes a result may have, or null for any.
     * @return Generator<Entry>
     *
     * @throws OperationException
     */
    private function search(
        array $groups,
        string $backlink,
        ?array $classes,
        OperationSignalInterface $signal,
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
            AttributeTypeOid::NAME_OBJECT_CLASS,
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
                attributes: SearchAttributes::Stored,
                signal: $signal,
            ),
        )->entries();
    }
}

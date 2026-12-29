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

namespace FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\GroupSubjectInterface;
use FreeDSx\Ldap\Server\AccessControl\Subject\TokenDecidedSubjectInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Token\BindToken;
use Throwable;

use function array_map;

/**
 * Decides whether a read-only node may admit an account, from the policy on its node entry and its local copy.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class CredentialPolicyEvaluator
{
    private const MEMBER_ATTRIBUTE = 'member';

    private const OBJECT_CLASS = 'objectclass';

    public function __construct(
        private readonly ReadBackendInterface $backend,
        private readonly ReloadableAccessControl $accessControl,
        private readonly AttributeTypeSpelling $spelling,
        private readonly ReferenceIntegrityInterface $references,
        private readonly LinkedAttributes $linked,
    ) {}

    /**
     * Decides for an account against a policy already resolved, judging whether its entry is held here.
     */
    public function decide(
        Dn $account,
        ResolvedCredentialPolicy $policy,
    ): CredentialPolicyDecision {
        try {
            $account = $this->spelling->dn($account);

            if (self::isReserved($account)) {
                return CredentialPolicyDecision::refuse(CredentialPolicyReason::ReservedContext);
            }

            $isLocal = $this->backend->get(
                $account,
                new EntryProjection(
                    [self::OBJECT_CLASS],
                    0,
                ),
            ) !== null;

            return $this->evaluate(
                $account,
                $policy,
                $isLocal,
            );
        } catch (Throwable) {
            // Any answer to a failure but a refusal would reveal that the name exists.
            return CredentialPolicyDecision::refuse(CredentialPolicyReason::Undecided);
        }
    }

    /**
     * Looks up the administrators and, as the replica's copy would hold them, the policy's groups and subtrees.
     *
     * @param Dn $syncBase The base the replica's data tree was synced under, which bounds what its copy can resolve.
     *
     * @throws OperationException
     */
    public function resolve(
        CredentialPolicy $policy,
        Dn $syncBase,
    ): ResolvedCredentialPolicy {
        $base = $this->spelling->dn($syncBase);
        $subtrees = fn(Dn $subtree): bool => $this->resolvesSubtree(
            $subtree,
            $base,
        );
        $groups = fn(Dn $group): ?Entry => $this->group(
            $group,
            $base,
        );

        return new ResolvedCredentialPolicy(
            $policy,
            array_map(
                $subtrees,
                $policy->denySubtrees,
            ),
            array_map(
                $groups,
                $policy->denyGroups,
            ),
            array_map(
                $subtrees,
                $policy->allowSubtrees,
            ),
            array_map(
                $groups,
                $policy->allowGroups,
            ),
            $this->administrators(),
        );
    }

    /**
     * Decides for an account whose entry is held here, against a policy already resolved.
     *
     * @param ?string $accountUuid Keys the policy's member sets.
     */
    public function decideHeld(
        Dn $account,
        ResolvedCredentialPolicy $policy,
        ?string $accountUuid = null,
    ): CredentialPolicyDecision {
        try {
            $account = $this->spelling->dn($account);

            if (self::isReserved($account)) {
                return CredentialPolicyDecision::refuse(CredentialPolicyReason::ReservedContext);
            }
            if ($policy->members !== null && $accountUuid === null) {
                return CredentialPolicyDecision::refuse(CredentialPolicyReason::Undecided);
            }

            return $this->evaluate(
                $account,
                $policy,
                true,
                $accountUuid === null ? null : $policy->members?->of($accountUuid),
            );
        } catch (Throwable $e) {
            return CredentialPolicyDecision::undecided(
                CredentialPolicyReason::Undecided,
                $e,
            );
        }
    }

    /**
     * How many times the rules naming the administrators were replaced, as a reload changes no stored entry.
     */
    public function administratorsGeneration(): int
    {
        return $this->accessControl->generation();
    }

    private static function isReserved(Dn $account): bool
    {
        return ConfigDn::Root->contains($account) || ConfigDn::Shared->contains($account);
    }

    /**
     * @param ?AccountMemberships $memberships From the member sets, or null to check groups live.
     *
     * @throws OperationException
     */
    private function evaluate(
        Dn $account,
        ResolvedCredentialPolicy $policy,
        bool $isLocal,
        ?AccountMemberships $memberships = null,
    ): CredentialPolicyDecision {
        return $this->administrator(
            $account,
            $policy->administrators,
            $isLocal,
            $memberships,
        ) ?? $this->denied(
            $account,
            $policy,
            $isLocal,
            $memberships,
        ) ?? $this->allowed(
            $account,
            $policy,
            $memberships,
        );
    }

    private function administrator(
        Dn $account,
        ResolvedAdministrators $resolved,
        bool $isLocal,
        ?AccountMemberships $memberships,
    ): ?CredentialPolicyDecision {
        if ($resolved->isUndecided) {
            return CredentialPolicyDecision::undecided(
                CredentialPolicyReason::AdministratorsUndecided,
                $resolved->cause,
            );
        }
        $token = BindToken::fromDn($account->toString());
        $isTokenDecided = true;

        try {
            foreach ($resolved->subjects as $administrators) {
                $matches = $administrators instanceof ResolvedAdministratorGroup
                    ? $this->isAdministratorGroupMember(
                        $account,
                        $administrators,
                        $memberships,
                    )
                    : $administrators->matches(
                        $token,
                        $account,
                    );

                if ($matches) {
                    return CredentialPolicyDecision::refuse(CredentialPolicyReason::Administrator);
                }

                $isTokenDecided = $isTokenDecided && $administrators instanceof TokenDecidedSubjectInterface;
            }
        } catch (Throwable $e) {
            return CredentialPolicyDecision::undecided(
                CredentialPolicyReason::AdministratorsUndecided,
                $e,
            );
        }

        // Only a subject the token alone decides can say no without the account's entry held here.
        if (!$isLocal && !$isTokenDecided) {
            return CredentialPolicyDecision::refuse(CredentialPolicyReason::AccountNotLocal);
        }

        return null;
    }

    /**
     * Read directly, as a subject's cached decision lags a member just added.
     */
    private function administrators(): ResolvedAdministrators
    {
        $subjects = [];

        try {
            foreach ($this->accessControl->administrators() as $subject) {
                $subjects[] = $subject instanceof GroupSubjectInterface
                    ? $this->administratorGroup($subject)
                    : $subject;
            }
        } catch (Throwable $e) {
            return ResolvedAdministrators::undecided($e);
        }

        return new ResolvedAdministrators($subjects);
    }

    /**
     * Reads every value when no back-link names the group from its members.
     *
     * @throws OperationException
     */
    private function administratorGroup(GroupSubjectInterface $subject): ResolvedAdministratorGroup
    {
        $attribute = $subject->memberAttribute();
        $isBacklinked = $this->linked->backlinks()->reversing($attribute) !== [];
        $dn = $subject->groupDn();
        $group = $this->backend->get(
            $dn,
            new EntryProjection(
                [
                    self::OBJECT_CLASS,
                    Attribute::normalizeName($attribute),
                ],
                $isBacklinked ? EntryProjection::DEFAULT_LINK_CAP : null,
            ),
        );

        // Only an entry whose class back-links its members is a group, as on other servers.
        $isGroup = $group === null || !$isBacklinked || $this->linked->isBacklinkedBy(
            $group,
            $attribute,
        );

        return new ResolvedAdministratorGroup(
            $dn,
            $isGroup ? $group : null,
            $attribute,
        );
    }

    /**
     * @throws OperationException
     * @throws SubjectEvaluationException when the group could not be read
     */
    private function isAdministratorGroupMember(
        Dn $account,
        ResolvedAdministratorGroup $administrators,
        ?AccountMemberships $memberships,
    ): bool {
        if ($administrators->group === null) {
            throw new SubjectEvaluationException('An administrators group could not be read.');
        }
        if ($memberships !== null) {
            return $memberships->isAdministrator;
        }

        return $this->backend->isGroupMember(
            $account,
            $administrators->group,
            $administrators->memberAttribute,
        );
    }

    /**
     * @throws OperationException
     */
    private function denied(
        Dn $account,
        ResolvedCredentialPolicy $policy,
        bool $isLocal,
        ?AccountMemberships $memberships,
    ): ?CredentialPolicyDecision {
        // Nesting is walked up from the account's own entry, and without it a group cannot say no.
        if (!$isLocal && $policy->policy->denyGroups !== []) {
            return CredentialPolicyDecision::refuse(CredentialPolicyReason::AccountNotLocal);
        }
        if ($policy->policy->unusable !== []) {
            return CredentialPolicyDecision::refuse(
                CredentialPolicyReason::UnusablePolicy,
                $policy->policy->unusable[0],
            );
        }

        return self::deniedBySubtree(
            $account,
            $policy,
        ) ?? $this->deniedByGroup(
            $account,
            $policy,
            $memberships,
        );
    }

    private static function deniedBySubtree(
        Dn $account,
        ResolvedCredentialPolicy $policy,
    ): ?CredentialPolicyDecision {
        foreach ($policy->policy->denySubtrees as $position => $subtree) {
            if (!$policy->denySubtreesResolved[$position]) {
                return CredentialPolicyDecision::refuse(
                    CredentialPolicyReason::UnresolvedDeny,
                    NodeEntry::ATTRIBUTE_DENY_SUBTREE,
                );
            }
            if ($account->isDescendantOf($subtree)) {
                return CredentialPolicyDecision::refuse(
                    CredentialPolicyReason::DeniedSubtree,
                    NodeEntry::ATTRIBUTE_DENY_SUBTREE,
                );
            }
        }

        return null;
    }

    /**
     * @throws OperationException
     */
    private function deniedByGroup(
        Dn $account,
        ResolvedCredentialPolicy $policy,
        ?AccountMemberships $memberships,
    ): ?CredentialPolicyDecision {
        foreach ($policy->denyGroups as $group) {
            if ($group === null) {
                return CredentialPolicyDecision::refuse(
                    CredentialPolicyReason::UnresolvedDeny,
                    NodeEntry::ATTRIBUTE_DENY_GROUP,
                );
            }

            $isMember = $memberships !== null
                ? $memberships->isDenied
                : $this->isMember(
                    $account,
                    $group,
                );

            if ($isMember) {
                return CredentialPolicyDecision::refuse(
                    CredentialPolicyReason::DeniedGroup,
                    NodeEntry::ATTRIBUTE_DENY_GROUP,
                );
            }
        }

        return null;
    }

    /**
     * @throws OperationException
     */
    private function allowed(
        Dn $account,
        ResolvedCredentialPolicy $policy,
        ?AccountMemberships $memberships,
    ): CredentialPolicyDecision {
        $isAllowed = self::isAllowedBySubtree(
            $account,
            $policy,
        ) || $this->isAllowedByGroup(
            $account,
            $policy,
            $memberships,
        );

        if (!$policy->policy->hasAllow || $isAllowed) {
            return CredentialPolicyDecision::allow();
        }

        return CredentialPolicyDecision::refuse(CredentialPolicyReason::NotAllowed);
    }

    private static function isAllowedBySubtree(
        Dn $account,
        ResolvedCredentialPolicy $policy,
    ): bool {
        foreach ($policy->policy->allowSubtrees as $position => $subtree) {
            if ($policy->allowSubtreesResolved[$position] && $account->isDescendantOf($subtree)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @throws OperationException
     */
    private function isAllowedByGroup(
        Dn $account,
        ResolvedCredentialPolicy $policy,
        ?AccountMemberships $memberships,
    ): bool {
        if ($memberships !== null) {
            return $memberships->isAllowed;
        }

        foreach ($policy->allowGroups as $group) {
            if ($group === null) {
                continue;
            }

            $isMember = $this->isMember(
                $account,
                $group,
            );

            if ($isMember) {
                return true;
            }
        }

        return false;
    }

    /**
     * A subtree inside the synced tree resolves only when held here, as a renamed or missing base names nothing.
     *
     * @throws OperationException
     */
    private function resolvesSubtree(
        Dn $subtree,
        Dn $base,
    ): bool {
        if (!$subtree->isDescendantOf($base) || $subtree->equals($base)) {
            return true;
        }

        $entry = $this->backend->get(
            $subtree,
            new EntryProjection(
                [self::OBJECT_CLASS],
                0,
            ),
        );

        return $entry !== null && !$this->isAlias($entry);
    }

    /**
     * A group resolves only within the synced tree, held here as a group class that names members.
     *
     * @throws OperationException
     */
    private function group(
        Dn $group,
        Dn $base,
    ): ?Entry {
        if (!$group->isDescendantOf($base)) {
            return null;
        }

        $entry = $this->backend->get(
            $group,
            new EntryProjection([
                self::OBJECT_CLASS,
                self::MEMBER_ATTRIBUTE,
            ]),
        );

        if ($entry === null || $this->isAlias($entry)) {
            return null;
        }
        $isGroup = $this->linked->isBacklinkedBy(
            $entry,
            self::MEMBER_ATTRIBUTE,
        );

        if (!$isGroup) {
            return null;
        }
        if (!$entry->has(self::MEMBER_ATTRIBUTE) && !$this->hasMembersHeldElsewhere($group)) {
            return null;
        }

        return $entry;
    }

    /**
     * Whether the group names members this copy does not hold, which it keeps aside rather than as values.
     */
    private function hasMembersHeldElsewhere(Dn $group): bool
    {
        $member = new Attribute(self::MEMBER_ATTRIBUTE);

        foreach ($this->references->unresolvedReferences($group) as $name) {
            if ((new Attribute($name))->equals($member)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @throws OperationException
     */
    private function isMember(
        Dn $account,
        Entry $group,
    ): bool {
        if (!$group->has(self::MEMBER_ATTRIBUTE)) {
            return false;
        }

        return $this->backend->isGroupMember(
            $account,
            $group,
            self::MEMBER_ATTRIBUTE,
        );
    }

    private function isAlias(Entry $entry): bool
    {
        return $entry
            ->get(self::OBJECT_CLASS)
            ?->has(
                ObjectClassOid::NAME_ALIAS,
                caseSensitive: false,
            ) === true;
    }
}

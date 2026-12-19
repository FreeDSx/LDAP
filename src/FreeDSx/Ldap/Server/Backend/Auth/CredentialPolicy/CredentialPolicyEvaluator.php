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
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\AccessControl\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\TokenDecidedSubjectInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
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
     * Looks up the policy's groups and subtrees within the sync base, as the replica's copy would hold them.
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
        );
    }

    /**
     * Decides for an account whose entry is held here, against a policy already resolved.
     */
    public function decideHeld(
        Dn $account,
        ResolvedCredentialPolicy $policy,
    ): CredentialPolicyDecision {
        try {
            $account = $this->spelling->dn($account);

            if (self::isReserved($account)) {
                return CredentialPolicyDecision::refuse(CredentialPolicyReason::ReservedContext);
            }

            return $this->evaluate(
                $account,
                $policy,
                true,
            );
        } catch (Throwable) {
            return CredentialPolicyDecision::refuse(CredentialPolicyReason::Undecided);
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
     * @throws OperationException
     */
    private function evaluate(
        Dn $account,
        ResolvedCredentialPolicy $policy,
        bool $isLocal,
    ): CredentialPolicyDecision {
        return $this->administrator(
            $account,
            $isLocal,
        ) ?? $this->denied(
            $account,
            $policy,
            $isLocal,
        ) ?? $this->allowed(
            $account,
            $policy,
        );
    }

    private function administrator(
        Dn $account,
        bool $isLocal,
    ): ?CredentialPolicyDecision {
        $token = BindToken::fromDn($account->toString());
        $isTokenDecided = true;

        try {
            foreach ($this->accessControl->administrators() as $administrators) {
                $matches = $administrators->matches(
                    $token,
                    $account,
                );

                if ($matches) {
                    return CredentialPolicyDecision::refuse(CredentialPolicyReason::Administrator);
                }

                $isTokenDecided = $isTokenDecided && $administrators instanceof TokenDecidedSubjectInterface;
            }
        } catch (Throwable) {
            return CredentialPolicyDecision::refuse(CredentialPolicyReason::AdministratorsUndecided);
        }

        // Only a subject the token alone decides can say no without the account's entry held here.
        if (!$isLocal && !$isTokenDecided) {
            return CredentialPolicyDecision::refuse(CredentialPolicyReason::AccountNotLocal);
        }

        return null;
    }

    /**
     * @throws OperationException
     */
    private function denied(
        Dn $account,
        ResolvedCredentialPolicy $policy,
        bool $isLocal,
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
    ): ?CredentialPolicyDecision {
        foreach ($policy->denyGroups as $group) {
            if ($group === null) {
                return CredentialPolicyDecision::refuse(
                    CredentialPolicyReason::UnresolvedDeny,
                    NodeEntry::ATTRIBUTE_DENY_GROUP,
                );
            }

            $isMember = $this->isMember(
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
    ): CredentialPolicyDecision {
        $isAllowed = self::isAllowedBySubtree(
            $account,
            $policy,
        ) || $this->isAllowedByGroup(
            $account,
            $policy,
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
    ): bool {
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
     * A group resolves only within the synced tree, held here and naming members, even ones held only elsewhere.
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

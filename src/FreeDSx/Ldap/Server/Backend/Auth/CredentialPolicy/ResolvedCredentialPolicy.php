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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\AccessControl\Subject\DnSubjectMatcher;

use function hash;
use function implode;
use function ksort;

/**
 * A credential policy with its groups, subtrees and administrators looked up once, to decide many accounts against.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ResolvedCredentialPolicy
{
    private const DENY_SUBTREE = 'ds:';

    private const ALLOW_SUBTREE = 'as:';

    private const DENY_GROUP = 'dg:';

    private const ADMINISTRATOR = 'ad:';

    private const ADMINISTRATORS_GROUP = 'ag:';

    private const ADMINISTRATORS = 'administrators';

    /**
     * @param array<int, bool> $denySubtreesResolved Whether each deny subtree resolves, by its position in the policy.
     * @param array<int, ?Entry> $denyGroups Each deny group's entry, or null where it does not resolve, by position.
     * @param array<int, bool> $allowSubtreesResolved Whether each allow subtree resolves, by its position.
     * @param array<int, ?Entry> $allowGroups Each allow group's entry, or null where it does not resolve, by position.
     * @param ?CredentialMemberSets $members Decides membership in place of a live check, when set.
     */
    public function __construct(
        public CredentialPolicy $policy,
        public array $denySubtreesResolved,
        public array $denyGroups,
        public array $allowSubtreesResolved,
        public array $allowGroups,
        public ResolvedAdministrators $administrators,
        public ?CredentialMemberSets $members = null,
    ) {}

    public function withMembers(?CredentialMemberSets $members): self
    {
        return new self(
            $this->policy,
            $this->denySubtreesResolved,
            $this->denyGroups,
            $this->allowSubtreesResolved,
            $this->allowGroups,
            $this->administrators,
            $members,
        );
    }

    /**
     * A digest of which named groups and subtrees resolve, and of who the administrators are.
     */
    public function shape(): string
    {
        $resolved = self::subtrees(
            self::DENY_SUBTREE,
            $this->policy->denySubtrees,
            $this->denySubtreesResolved,
        ) + self::subtrees(
            self::ALLOW_SUBTREE,
            $this->policy->allowSubtrees,
            $this->allowSubtreesResolved,
        );

        foreach ($this->policy->denyGroups as $position => $group) {
            $resolved[self::DENY_GROUP . $group->normalizedString()] = ($this->denyGroups[$position] ?? null) !== null;
        }
        foreach ($this->administrators->subjects as $subject) {
            if ($subject instanceof ResolvedAdministratorGroup) {
                $resolved[self::ADMINISTRATORS_GROUP . $subject->dn->normalizedString()] = $subject->group !== null;
            } elseif ($subject instanceof DnSubjectMatcher) {
                $resolved[self::ADMINISTRATOR . $subject->normalizedDn()] = true;
            }
        }
        $resolved[self::ADMINISTRATORS] = !$this->administrators->isUndecided;

        // Sorted, as the policy's values have no fixed order.
        ksort($resolved);
        $parts = [];

        foreach ($resolved as $name => $isResolved) {
            $parts[] = $name . '=' . ($isResolved ? '1' : '0');
        }

        return hash(
            'sha256',
            implode(
                "\0",
                $parts,
            ),
        );
    }

    /**
     * @param array<int, Dn> $subtrees
     * @param array<int, bool> $subtreesResolved
     * @return array<string, bool>
     */
    private static function subtrees(
        string $prefix,
        array $subtrees,
        array $subtreesResolved,
    ): array {
        $resolved = [];

        foreach ($subtrees as $position => $subtree) {
            $resolved[$prefix . $subtree->normalizedString()] = $subtreesResolved[$position] ?? false;
        }

        return $resolved;
    }
}

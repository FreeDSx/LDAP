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
    /**
     * @param array<int, bool> $denySubtreesResolved Whether each deny subtree resolves, by its position in the policy.
     * @param array<int, ?Entry> $denyGroups Each deny group's entry, or null where it does not resolve, by position.
     * @param array<int, bool> $allowSubtreesResolved Whether each allow subtree resolves, by its position.
     * @param array<int, ?Entry> $allowGroups Each allow group's entry, or null where it does not resolve, by position.
     */
    public function __construct(
        public CredentialPolicy $policy,
        public array $denySubtreesResolved,
        public array $denyGroups,
        public array $allowSubtreesResolved,
        public array $allowGroups,
        public ResolvedAdministrators $administrators,
    ) {}

    /**
     * A digest of which named groups and subtrees resolve.
     */
    public function shape(): string
    {
        $resolved = self::subtrees(
            'ds:',
            $this->policy->denySubtrees,
            $this->denySubtreesResolved,
        ) + self::subtrees(
            'as:',
            $this->policy->allowSubtrees,
            $this->allowSubtreesResolved,
        );

        foreach ($this->policy->denyGroups as $position => $group) {
            $resolved['dg:' . $group->normalizedString()] = ($this->denyGroups[$position] ?? null) !== null;
        }
        $resolved['administrators'] = !$this->administrators->isUndecided;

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

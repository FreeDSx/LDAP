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

use FreeDSx\Ldap\Entry\Entry;

/**
 * A credential policy with its groups and subtrees looked up once, to decide many accounts against.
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
    ) {}
}

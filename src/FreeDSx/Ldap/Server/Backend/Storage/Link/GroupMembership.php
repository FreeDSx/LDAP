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

namespace FreeDSx\Ldap\Server\Backend\Storage\Link;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\CompareEvaluator;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\Backlinks;

use function array_pop;

/**
 * Decides group membership from the group's own values, then up the member's back-links through nested groups.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class GroupMembership
{
    public function __construct(
        private LinkedValueLookupInterface $links,
        private Backlinks $backlinks,
        private CompareEvaluator $comparer,
    ) {}

    /**
     * Membership direct or through nested groups, or direct only when no back-link reverses the attribute.
     *
     * @throws OperationException
     */
    public function isMember(
        Dn $member,
        Entry $group,
        string $memberAttribute,
    ): bool {
        // Only the group's own values hold a tagged or subtype member, as neither is a link.
        $direct = $this->comparer->matches(
            $group,
            Filters::equal(
                $memberAttribute,
                $member->toString(),
            ),
        );
        $backlink = $this->backlinks->reversing($memberAttribute)[0] ?? null;

        if ($direct || $backlink === null) {
            return $direct;
        }

        return $this->reaches(
            $member,
            $group->getDn()->normalizedString(),
            $backlink,
        );
    }

    /**
     * Each group is read once, which ends a cycle rather than repeating it.
     */
    private function reaches(
        Dn $member,
        string $group,
        string $backlink,
    ): bool {
        $visited = [$member->normalizedString() => true];
        $pending = [$member];

        while (($next = array_pop($pending)) !== null) {
            $parents = $this->links->linkValues(
                $next,
                $backlink,
            );

            foreach ($parents as $value) {
                $parent = new Dn($value);
                $key = $parent->normalizedString();

                if ($key === $group) {
                    return true;
                }
                if (!isset($visited[$key])) {
                    $visited[$key] = true;
                    $pending[] = $parent;
                }
            }
        }

        return false;
    }
}

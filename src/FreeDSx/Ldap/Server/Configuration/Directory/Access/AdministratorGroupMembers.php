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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;

use function array_pop;
use function in_array;
use function strtolower;

/**
 * Finds the members of the administrators' groups by name, including those of the groups nested in them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AdministratorGroupMembers
{
    public function __construct(
        private ReadEntryInterface $storage,
        private Schema $schema,
        private AttributeTypeSpelling $spelling,
    ) {}

    /**
     * Whether a member is one of the bases or beneath one.
     *
     * @param list<Dn> $groups
     */
    public function areWithin(
        array $groups,
        Dn ...$bases,
    ): bool {
        $seen = [];
        $pending = $groups;

        while (($group = array_pop($pending)) !== null) {
            foreach ($this->membersOf($group) as $member) {
                $key = $member->normalizedString();

                if (isset($seen[$key])) {
                    continue;
                }
                if (self::isWithinAny($member, $bases)) {
                    return true;
                }

                $seen[$key] = true;
                $pending[] = $member;
            }
        }

        return false;
    }

    /**
     * @return list<Dn>
     */
    private function membersOf(Dn $group): array
    {
        // Membership also counts the values of any type descending from it.
        $names = $this->schema->typeAndSubtypePrimaryNames(AttributeTypeOid::NAME_MEMBER)
            ?: [AttributeTypeOid::NAME_MEMBER];
        $entry = $this->storage->find(
            $group->normalize(),
            EntryProjection::unbounded($names),
        );
        $members = [];

        foreach ($entry?->getAttributes() ?? [] as $attribute) {
            $name = strtolower($this->schema->canonicalAttributeName($attribute->getName()));

            if (!in_array($name, $names, true)) {
                continue;
            }

            foreach ($attribute->getValues() as $value) {
                $members[] = $this->spelling->dn(new Dn($value));
            }
        }

        return $members;
    }

    /**
     * @param array<Dn> $bases
     */
    private static function isWithinAny(
        Dn $member,
        array $bases,
    ): bool {
        foreach ($bases as $base) {
            if ($member->isDescendantOf($base)) {
                return true;
            }
        }

        return false;
    }
}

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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check;

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Schema;

use function array_pop;

/**
 * Finds the parents of a definition at every level.
 *
 * Note: A definition is among its own parents when they lead back to it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ParentDefinitions
{
    /**
     * @return array<string, AttributeType> By OID.
     */
    public static function ofAttributeType(
        AttributeType $type,
        Schema $schema,
    ): array {
        $parents = [];
        $next = $type->superTypeOid;

        while ($next !== null) {
            $parent = $schema->getAttributeType($next);

            if ($parent === null || isset($parents[$parent->oid])) {
                break;
            }
            $parents[$parent->oid] = $parent;
            $next = $parent->superTypeOid;
        }

        return $parents;
    }

    /**
     * @return array<string, ObjectClass> By OID.
     */
    public static function ofObjectClass(
        ObjectClass $class,
        Schema $schema,
    ): array {
        $parents = [];
        $pending = $class->superClassOids;

        while ($pending !== []) {
            $parent = $schema->getObjectClass(array_pop($pending));

            if ($parent === null || isset($parents[$parent->oid])) {
                continue;
            }
            $parents[$parent->oid] = $parent;
            $pending = [...$pending, ...$parent->superClassOids];
        }

        return $parents;
    }
}

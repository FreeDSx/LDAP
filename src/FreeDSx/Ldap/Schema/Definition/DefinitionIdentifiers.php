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

namespace FreeDSx\Ldap\Schema\Definition;

use function array_map;
use function array_values;
use function strtolower;

/**
 * What a definition can be referred to by.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DefinitionIdentifiers
{
    /**
     * @return list<string> The OID and the lowercased names.
     */
    public static function of(AttributeType|ObjectClass|LdapSyntax|MatchingRule $definition): array
    {
        return $definition instanceof LdapSyntax
            ? [$definition->oid]
            : [
                $definition->oid,
                ...array_values(array_map(
                    strtolower(...),
                    $definition->names,
                )),
            ];
    }
}

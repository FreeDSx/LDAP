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

namespace FreeDSx\Ldap\Schema\Validation;

use FreeDSx\Ldap\Exception\SchemaParseException;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\DefinitionIdentifiers;
use FreeDSx\Ldap\Schema\Definition\LdapSyntax;
use FreeDSx\Ldap\Schema\Definition\MatchingRule;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;

use function array_fill_keys;
use function sprintf;

/**
 * Checks that no name or OID is defined twice, unless both definitions are the same.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DistinctDefinitionsValidator
{
    /**
     * @param list<AttributeType|ObjectClass|LdapSyntax|MatchingRule> $definitions
     * @throws SchemaParseException
     */
    public function validate(array $definitions): void
    {
        $defined = [];

        foreach ($definitions as $definition) {
            $described = array_fill_keys(
                DefinitionIdentifiers::of($definition),
                $definition->toDescriptionString(),
            );
            $this->assertNotDefinedDifferently(
                $described,
                $defined,
            );
            $defined += $described;
        }
    }

    /**
     * @param array<string> $described The description of a definition by each of its names and its OID.
     * @param array<string> $defined The same for every definition before it.
     * @throws SchemaParseException
     */
    private function assertNotDefinedDifferently(
        array $described,
        array $defined,
    ): void {
        foreach ($described as $identifier => $description) {
            if (($defined[$identifier] ?? $description) === $description) {
                continue;
            }

            throw new SchemaParseException(sprintf(
                'The name or OID "%s" is used by two different definitions.',
                $identifier,
            ));
        }
    }
}

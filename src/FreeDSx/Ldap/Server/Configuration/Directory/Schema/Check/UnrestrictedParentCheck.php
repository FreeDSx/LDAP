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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Schema;

use function sprintf;

/**
 * No attribute is a subtype of one the server restricts.
 *
 * Note: The restrictions do not extend to subtypes.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class UnrestrictedParentCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->attributeTypes() as $type) {
            self::assertParentsUnrestricted(
                $type,
                $checked->complete,
            );
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertParentsUnrestricted(
        AttributeType $type,
        Schema $complete,
    ): void {
        $parents = ParentDefinitions::ofAttributeType(
            $type,
            $complete,
        );

        foreach ($parents as $parent) {
            if (!RestrictedAttributes::contain($parent, $complete)) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The attribute "%s" cannot be a subtype of "%s", which the server restricts.',
                $type->primaryName(),
                $parent->primaryName(),
            ));
        }
    }
}

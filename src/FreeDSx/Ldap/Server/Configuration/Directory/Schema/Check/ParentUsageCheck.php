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
 * An attribute has the usage of its direct supertype (RFC 4512 2.5.1).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ParentUsageCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->attributeTypes() as $type) {
            $parent = self::parentOf(
                $type,
                $checked->complete,
            );

            if ($parent === null || $parent->usage === $type->usage) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The attribute "%s" must have the same usage as "%s", its parent.',
                $type->primaryName(),
                $parent->primaryName(),
            ));
        }
    }

    private static function parentOf(
        AttributeType $type,
        Schema $complete,
    ): ?AttributeType {
        return $type->superTypeOid === null
            ? null
            : $complete->getAttributeType($type->superTypeOid);
    }
}

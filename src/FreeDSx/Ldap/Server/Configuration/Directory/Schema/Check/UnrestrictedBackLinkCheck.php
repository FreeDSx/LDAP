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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Schema;

use function sprintf;

/**
 * No attribute is the reverse of one the server restricts.
 *
 * Note: The restrictions do not extend to the reverse.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class UnrestrictedBackLinkCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->attributeTypes() as $type) {
            $reversed = self::reversedBy(
                $type,
                $checked->complete,
            );

            if ($reversed === null || !RestrictedAttributes::contain($reversed, $checked->complete)) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The attribute "%s" cannot be the reverse of "%s", which the server restricts.',
                $type->primaryName(),
                $reversed->primaryName(),
            ));
        }
    }

    private static function reversedBy(
        AttributeType $type,
        Schema $complete,
    ): ?AttributeType {
        $reversed = $type->linkedBy();

        return $reversed === null
            ? null
            : $complete->getAttributeType(Attribute::normalizeName($reversed));
    }
}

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
use FreeDSx\Ldap\Schema\Definition\ObjectClass;

use function sprintf;

/**
 * No attribute or object class has parents that lead back to it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OwnParentCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->attributeTypes() as $type) {
            self::assertNotAmong(
                $type,
                ParentDefinitions::ofAttributeType(
                    $type,
                    $checked->complete,
                ),
            );
        }

        foreach ($checked->objectClasses() as $class) {
            self::assertNotAmong(
                $class,
                ParentDefinitions::ofObjectClass(
                    $class,
                    $checked->complete,
                ),
            );
        }
    }

    /**
     * @param array<string, AttributeType|ObjectClass> $parents
     * @throws InvalidArgumentException
     */
    private static function assertNotAmong(
        AttributeType|ObjectClass $definition,
        array $parents,
    ): void {
        if (!isset($parents[$definition->oid])) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The definition of "%s" is its own parent.',
            $definition->primaryName(),
        ));
    }
}

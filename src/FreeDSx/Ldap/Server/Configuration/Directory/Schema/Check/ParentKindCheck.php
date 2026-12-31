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
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Definition\ObjectClassType;
use FreeDSx\Ldap\Schema\Schema;

use function sprintf;

/**
 * The direct parents of an object class are abstract or of its own kind (RFC 4512 2.4).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ParentKindCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->objectClasses() as $class) {
            self::assertParentKinds(
                $class,
                $checked->complete,
            );
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertParentKinds(
        ObjectClass $class,
        Schema $complete,
    ): void {
        foreach ($class->superClassOids as $name) {
            $parent = $complete->getObjectClass($name);

            if ($parent === null || $parent->type === ObjectClassType::AbstractClass || $parent->type === $class->type) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The object class "%s" is %s and cannot be a subclass of "%s", which is %s.',
                $class->primaryName(),
                $class->type->value,
                $parent->primaryName(),
                $parent->type->value,
            ));
        }
    }
}

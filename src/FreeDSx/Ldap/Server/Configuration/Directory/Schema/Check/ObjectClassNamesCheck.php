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
use FreeDSx\Ldap\Schema\Validation\Syntax\OidSyntaxValidator;

use function sprintf;

/**
 * An object class only has names that an entry can hold as its class.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ObjectClassNamesCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->objectClasses() as $class) {
            self::assertNamesWellFormed($class);
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertNamesWellFormed(ObjectClass $class): void
    {
        foreach ($class->names as $name) {
            if (OidSyntaxValidator::isDescriptor($name)) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The object class "%s" has a name that is not a valid one.',
                $class->oid,
            ));
        }
    }
}

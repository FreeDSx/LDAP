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
use FreeDSx\Ldap\Schema\Validation\Syntax\OidSyntaxValidator;

use function sprintf;

/**
 * Every definition has a numeric OID.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WellFormedOIDsCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->set->all() as $definition) {
            if (OidSyntaxValidator::isNumericForm($definition->oid)) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The OID "%s" is not a valid one.',
                $definition->oid,
            ));
        }
    }
}

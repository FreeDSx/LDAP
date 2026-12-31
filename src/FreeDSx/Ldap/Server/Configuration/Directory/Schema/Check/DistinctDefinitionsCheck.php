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
use FreeDSx\Ldap\Exception\SchemaParseException;
use FreeDSx\Ldap\Schema\Validation\DistinctDefinitionsValidator;

/**
 * No name or OID is defined twice across the sets, unless both definitions are the same.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DistinctDefinitionsCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        try {
            (new DistinctDefinitionsValidator())->validate($checked->definitionsSoFar());
        } catch (SchemaParseException $e) {
            throw new InvalidArgumentException(
                $e->getMessage(),
                previous: $e,
            );
        }
    }
}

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
use FreeDSx\Ldap\Schema\SchemaLoadMode;
use FreeDSx\Ldap\Schema\Validation\SchemaReferenceValidator;

/**
 * Every definition another one names exists.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReferencesCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        try {
            (new SchemaReferenceValidator($checked->complete))->validate(
                $checked->set->definitions,
                SchemaLoadMode::Strict,
            );
        } catch (SchemaParseException $e) {
            throw new InvalidArgumentException(
                $e->getMessage(),
                previous: $e,
            );
        }
    }
}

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

use function sprintf;

/**
 * No name or OID is one kept for the server.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NotReservedCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->set->identifiers() as $identifier) {
            if (!ReservedIdentifiers::contain($identifier)) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The name or OID "%s" is reserved for the server.',
                $identifier,
            ));
        }
    }
}

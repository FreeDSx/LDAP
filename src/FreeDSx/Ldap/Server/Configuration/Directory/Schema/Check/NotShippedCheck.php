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
use FreeDSx\Ldap\Schema\Schema;

use function array_filter;
use function array_unique;
use function implode;
use function sprintf;

/**
 * No name or OID is one the server already defines.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NotShippedCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        $shipped = array_unique(array_filter(
            $checked->set->identifiers(),
            static fn(string $identifier): bool => self::isShipped(
                $identifier,
                $checked->shipped,
            ),
        ));

        if ($shipped === []) {
            return;
        }

        // Every one is named at once because a file from another server usually holds many.
        throw new InvalidArgumentException(sprintf(
            'The server already defines these and they cannot be defined again: %s.',
            implode(
                ', ',
                $shipped,
            ),
        ));
    }

    private static function isShipped(
        string $identifier,
        Schema $shipped,
    ): bool {
        return $shipped->oidFor($identifier) !== null
            || $shipped->getSyntax($identifier) !== null;
    }
}

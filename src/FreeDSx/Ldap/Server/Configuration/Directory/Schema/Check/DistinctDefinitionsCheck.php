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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSet;

use function sprintf;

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
        // A clash within the set must not be blamed on an earlier one.
        self::assertDistinct($checked->set);

        foreach ($checked->earlier as $earlier) {
            self::assertDistinct(
                $checked->set,
                $earlier,
            );
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertDistinct(
        SchemaSet $set,
        ?SchemaSet $earlier = null,
    ): void {
        try {
            (new DistinctDefinitionsValidator())->validate([
                ...($earlier?->all() ?? []),
                ...$set->all(),
            ]);
        } catch (SchemaParseException $e) {
            $other = $earlier === null
                ? ''
                : sprintf(
                    ' The other one is in the schema "%s".',
                    $earlier->name,
                );

            throw new InvalidArgumentException(
                $e->getMessage() . $other,
                previous: $e,
            );
        }
    }
}

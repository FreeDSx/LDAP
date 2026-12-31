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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\CheckedSchemaSet;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\SchemaSetCheckInterface;

/**
 * Holds a schema set to the rules for its definitions, in order.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemaSetChecks
{
    /**
     * @param list<SchemaSetCheckInterface> $forNew What only a set that was never stored must meet.
     * @param list<SchemaSetCheckInterface> $forEvery What the server needs to use any set.
     */
    public function __construct(
        private array $forNew,
        private array $forEvery,
    ) {}

    /**
     * @throws InvalidArgumentException when a set not stored before redefines, extends or imitates what the server ships
     */
    public function assertNew(CheckedSchemaSet $checked): void
    {
        foreach ($this->forNew as $check) {
            $check->check($checked);
        }
    }

    /**
     * @throws InvalidArgumentException when the server cannot use a definition of the set
     */
    public function assertUsable(CheckedSchemaSet $checked): void
    {
        foreach ($this->forEvery as $check) {
            $check->check($checked);
        }
    }
}

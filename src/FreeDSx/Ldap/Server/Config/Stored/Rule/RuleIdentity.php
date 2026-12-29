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

namespace FreeDSx\Ldap\Server\Config\Stored\Rule;

use FreeDSx\Ldap\Exception\InvalidArgumentException;

/**
 * Checks the name and order that tell a stored rule from the others.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RuleIdentity
{
    /**
     * @throws InvalidArgumentException when the name is empty or the order is negative
     */
    public static function assertUsable(
        string $name,
        int $order,
    ): void {
        if ($name === '') {
            throw new InvalidArgumentException('A rule must have a name.');
        }
        if ($order < 0) {
            throw new InvalidArgumentException('The order of a rule must be zero or more.');
        }
    }
}

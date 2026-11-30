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

namespace Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy;

use FreeDSx\Ldap\Entry\Change;

/**
 * Finds the change a password policy decision made to one operational attribute.
 */
trait FindsPolicyChangesTrait
{
    /**
     * @param list<Change> $changes
     */
    private function findChange(
        array $changes,
        string $name,
    ): Change {
        $found = $this->findChangeOrNull(
            $changes,
            $name,
        );
        self::assertNotNull(
            $found,
            sprintf(
                'Expected change for "%s" in operational changes.',
                $name,
            ),
        );

        return $found;
    }

    /**
     * @param list<Change> $changes
     */
    private function findChangeOrNull(
        array $changes,
        string $name,
    ): ?Change {
        foreach ($changes as $change) {
            if (strcasecmp($change->getAttribute()->getName(), $name) === 0) {
                return $change;
            }
        }

        return null;
    }
}

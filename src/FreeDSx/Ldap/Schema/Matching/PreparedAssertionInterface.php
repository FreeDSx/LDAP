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

namespace FreeDSx\Ldap\Schema\Matching;

/**
 * An assertion value its rule has prepared once, to be tested against many attribute values.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PreparedAssertionInterface
{
    /**
     * Negative when the value sorts before the assertion, zero when they are equal, positive when it sorts after.
     */
    public function compare(string $value): int;

    /**
     * Whether the value equals the assertion under its rule.
     */
    public function matches(string $value): bool;
}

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
 * A substring assertion its rule has prepared once, to be tested against many attribute values.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PreparedSubstringInterface
{
    /**
     * Whether the value satisfies the substring assertion.
     */
    public function matches(string $value): bool;
}

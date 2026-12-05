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
 * A rule that reduces every value to one form before it, or a rule it delegates to, compares the value.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface NormalizingComparatorInterface
{
    /**
     * The form a value is compared in.
     */
    public function normalize(string $value): string;
}

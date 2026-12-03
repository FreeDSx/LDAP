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

namespace FreeDSx\Ldap\Server\Vlv;

use function max;

/**
 * The list positions a VLV window reads, from first to last, after any cut to the size limit.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WindowSpan
{
    public function __construct(
        public int $first,
        public int $last,
        public bool $isSizeLimited,
    ) {}

    public function length(): int
    {
        return max(
            0,
            $this->last - $this->first + 1,
        );
    }
}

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

namespace FreeDSx\Ldap\Server\Backend\Storage\Search;

/**
 * What a search needs from an entry once its filter has matched.
 *
 * @internal
 */
enum SearchAttributes
{
    case Requested;
    case Stored;
    case DNsOnly;

    public function includesDerived(): bool
    {
        return $this === self::Requested;
    }
}

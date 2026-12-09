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

namespace FreeDSx\Ldap\Server\Backend\Storage\Contract;

use FreeDSx\Ldap\Entry\Entry;

/**
 * An entry loaded under the update lock that storage adapters can subclass to carry opaque row metadata back to the write path.
 *
 * @internal
 */
readonly class EntryUpdateTarget
{
    public function __construct(public Entry $entry) {}
}

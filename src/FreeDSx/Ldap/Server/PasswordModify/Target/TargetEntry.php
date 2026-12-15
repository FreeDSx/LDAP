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

namespace FreeDSx\Ldap\Server\PasswordModify\Target;

use FreeDSx\Ldap\Entry\Entry;

/**
 * The entry a password modify changes, and whether it is the requester's own.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class TargetEntry
{
    public function __construct(
        public Entry $entry,
        public bool $isSelf,
    ) {}
}

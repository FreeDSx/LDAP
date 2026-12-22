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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;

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

    /**
     * The changes that store a new password, already hashed, on the entry.
     *
     * @return list<Change>
     *
     * @throws OperationException when the entry cannot take the password as hashed
     */
    public function changesStoring(string $encoded): array
    {
        return [
            Change::replace(
                AttributeTypeOid::NAME_USER_PASSWORD,
                $encoded,
            ),
        ];
    }
}

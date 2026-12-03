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

use FreeDSx\Ldap\Control\Sorting\SortKey;

/**
 * A VLV target named by a value, the first entry whose primary sort key reaches it (draft-ietf-ldapext-ldapv3-vlv-09).
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ValueTarget
{
    /**
     * @param bool $isConcealed Whether the primary key is withheld from the identity, reading as absent on every entry.
     */
    public function __construct(
        public string $assertion,
        public SortKey $primaryKey,
        public bool $isConcealed,
    ) {}
}

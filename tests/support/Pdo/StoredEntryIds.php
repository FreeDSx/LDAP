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

namespace Tests\Support\FreeDSx\Ldap\Pdo;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;

use function is_array;
use function is_numeric;

/**
 * Reads the storage key an entry is stored under, for a test driving a writer or reader that takes one.
 */
final class StoredEntryIds
{
    /**
     * The entry's storage key, or zero when nothing is stored at the DN.
     */
    public static function of(
        PdoConnection $connection,
        string $dn,
    ): int {
        $row = $connection
            ->execute(
                'SELECT entry_id FROM entries WHERE lc_dn = ?',
                [(new Dn($dn))->normalizedString()],
            )
            ->fetch();
        $id = is_array($row)
            ? $row['entry_id'] ?? null
            : null;

        return is_numeric($id)
            ? (int) $id
            : 0;
    }
}

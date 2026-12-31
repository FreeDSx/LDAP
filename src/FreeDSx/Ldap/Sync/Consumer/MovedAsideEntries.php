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

namespace FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Entry\Dn;

use function strtolower;

/**
 * The entries a replica moved aside for others, remembered for as long as its data sync runs.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class MovedAsideEntries
{
    /**
     * @var array<string, string> the DN each entry was moved aside from, keyed by lowercased entryUUID
     */
    private array $movedFrom = [];

    /**
     * @var array<string, true> the entries already carried over one sync point, keyed by lowercased entryUUID
     */
    private array $carried = [];

    public function add(
        string $uuid,
        Dn $from,
    ): void {
        $this->movedFrom[strtolower($uuid)] = $from->toString();
    }

    public function forget(string $uuid): void
    {
        $key = strtolower($uuid);

        unset(
            $this->movedFrom[$key],
            $this->carried[$key],
        );
    }

    /**
     * @return array<string, string> the DN each entry was moved aside from, keyed by lowercased entryUUID
     */
    public function all(): array
    {
        return $this->movedFrom;
    }

    /**
     * Whether this is the first sync point the entry is carried over.
     */
    public function carryOver(string $uuid): bool
    {
        $key = strtolower($uuid);

        if (isset($this->carried[$key])) {
            return false;
        }
        $this->carried[$key] = true;

        return true;
    }
}

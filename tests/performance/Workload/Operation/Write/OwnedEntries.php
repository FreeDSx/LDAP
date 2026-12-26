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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation\Write;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use LogicException;

/**
 * The entries this worker added and has not yet deleted, which modify and delete pick from.
 */
final class OwnedEntries
{
    /**
     * @var list<string>
     */
    private array $ownedDNs = [];

    private int $sequence = 0;

    public function __construct(
        private readonly int $workerId,
        private readonly string $writeBase,
    ) {}

    public function isEmpty(): bool
    {
        return $this->ownedDNs === [];
    }

    /**
     * A new entry named apart from every other worker's, owned once the server has added it.
     */
    public function next(): Entry
    {
        $seq = ++$this->sequence;
        $cn = "load-w{$this->workerId}-{$seq}";

        return new Entry(
            "cn={$cn}," . $this->writeBase,
            new Attribute(
                'cn',
                $cn,
            ),
            new Attribute(
                'objectClass',
                'inetOrgPerson',
                'extensibleObject',
            ),
            new Attribute(
                'sn',
                'Load',
            ),
            new Attribute(
                'uidNumber',
                (string) $seq,
            ),
        );
    }

    public function own(string $dn): void
    {
        $this->ownedDNs[] = $dn;
    }

    public function pick(): string
    {
        if ($this->ownedDNs === []) {
            throw new LogicException('A write op picked from no owned entry.');
        }

        return $this->ownedDNs[array_rand($this->ownedDNs)];
    }

    public function release(string $dn): void
    {
        $idx = array_search(
            $dn,
            $this->ownedDNs,
            true,
        );

        if ($idx === false) {
            return;
        }

        array_splice(
            $this->ownedDNs,
            $idx,
            1,
        );
    }
}

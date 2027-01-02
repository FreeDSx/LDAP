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

namespace FreeDSx\Ldap\Server\Backend\Storage\Import;

use FreeDSx\Ldap\Entry\Dn;

use function count;

/**
 * What a bulk import did, accumulated as it runs.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ImportResult
{
    private int $added = 0;

    /**
     * @var list<Dn>
     */
    private array $skipped = [];

    public function isEmpty(): bool
    {
        return $this->added === 0
            && $this->skipped === [];
    }

    public function recordAdded(): void
    {
        $this->added++;
    }

    public function recordSkipped(Dn $dn): void
    {
        $this->skipped[] = $dn;
    }

    public function added(): int
    {
        return $this->added;
    }

    /**
     * @return list<Dn>
     */
    public function skipped(): array
    {
        return $this->skipped;
    }

    public function skippedCount(): int
    {
        return count($this->skipped);
    }
}

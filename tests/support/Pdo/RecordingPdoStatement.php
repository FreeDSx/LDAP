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

use ArrayObject;
use PDOStatement;

/**
 * A prepared statement that records its query each time it runs.
 */
final class RecordingPdoStatement extends PDOStatement
{
    /**
     * @var ?ArrayObject<int, string>
     */
    private ?ArrayObject $runs = null;

    /**
     * @param ArrayObject<int, string> $runs
     */
    public function recordInto(ArrayObject $runs): void
    {
        $this->runs = $runs;
    }

    /**
     * @param array<int|string, mixed>|null $params
     */
    public function execute(?array $params = null): bool
    {
        $this->runs?->append($this->queryString);

        return parent::execute($params);
    }
}

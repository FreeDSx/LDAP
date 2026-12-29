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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Client;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Message;

use function array_shift;
use function current;
use function next;

/**
 * What a query worker answered, with its rows left packed until they are read.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerAnswer
{
    /**
     * @var array<array-key, mixed> The rows of the batch being read.
     */
    private array $rows = [];

    /**
     * @param list<Message> $batches
     */
    public function __construct(
        private array $batches = [],
        public readonly int $affected = 0,
    ) {}

    /**
     * @return array<array-key, mixed>|false
     */
    public function nextRow(): array|false
    {
        if (current($this->rows) === false) {
            $this->rows = $this->nextBatch();
        }
        $row = current($this->rows);
        next($this->rows);

        return $row === false
            ? false
            : (array) $row;
    }

    /**
     * @return array<array-key, mixed>
     */
    private function nextBatch(): array
    {
        return array_shift($this->batches)?->content() ?? [];
    }
}

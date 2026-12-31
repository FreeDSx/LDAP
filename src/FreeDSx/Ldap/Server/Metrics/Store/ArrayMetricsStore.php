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

namespace FreeDSx\Ldap\Server\Metrics\Store;

/**
 * Holds the metric values in the memory of the process that records them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ArrayMetricsStore implements MetricsStoreInterface
{
    /**
     * @param array<string, int> $values
     */
    public function __construct(private array $values = []) {}

    public function add(
        string $key,
        int $amount,
    ): void {
        $this->values[$key] = ($this->values[$key] ?? 0) + $amount;
    }

    public function set(
        string $key,
        int $value,
    ): void {
        $this->values[$key] = $value;
    }

    public function get(string $key): int
    {
        return $this->values[$key] ?? 0;
    }

    public function remove(string $key): void
    {
        unset($this->values[$key]);
    }

    public function rows(): array
    {
        return $this->values;
    }
}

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
 * Holds the named integer values the metrics are recorded into.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface MetricsStoreInterface
{
    /**
     * Adds to a value, starting it at zero on first use.
     */
    public function add(
        string $key,
        int $amount,
    ): void;

    public function set(
        string $key,
        int $value,
    ): void;

    /**
     * Returns the value, or zero when nothing is stored under the key.
     */
    public function get(string $key): int;

    public function remove(string $key): void;

    /**
     * The values of every process that shares the store.
     *
     * @return array<string, int>
     */
    public function rows(): array;
}

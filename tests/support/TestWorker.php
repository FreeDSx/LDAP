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

namespace Tests\Support\FreeDSx\Ldap;

use function getenv;
use function sprintf;
use function sys_get_temp_dir;

/**
 * Scopes the ports and files a test server uses to the run and worker running it, so neither can collide with another.
 *
 * Spawned server processes inherit the environment, so they derive the same values as the test that started them.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class TestWorker
{
    /**
     * The environment variable naming the slot a run holds, which keeps runs started side by side apart.
     */
    public const SLOT_VARIABLE = 'FREEDSX_TEST_SLOT';

    /**
     * The upstream a proxy test puts behind itself.
     */
    public const OFFSET_UPSTREAM = 1;

    /**
     * The provider a replication test reads from.
     */
    public const OFFSET_PROVIDER = 2;

    /**
     * The port a serial run outside any slot uses, kept as-is so a lone worker listens where it always has.
     */
    private const BASE_PORT = 10389;

    /**
     * Ports reserved per worker, leaving room for the upstream and provider a single test also spawns.
     */
    private const PORT_STRIDE = 10;

    /**
     * Ports reserved per slot, room for 40 workers.
     */
    private const SLOT_STRIDE = 400;

    private function __construct() {}

    /**
     * Index of the parallel worker running this process; 0 when the suite runs serially.
     */
    public static function token(): int
    {
        $token = getenv('TEST_TOKEN');

        return $token === false
            ? 0
            : (int) $token;
    }

    /**
     * The slot the run holds; 0 for a run started outside the slotted composer scripts.
     */
    public static function slot(): int
    {
        $slot = getenv(self::SLOT_VARIABLE);

        return $slot === false
            ? 0
            : (int) $slot;
    }

    public static function port(int $offset = 0): int
    {
        return self::BASE_PORT
            + (self::slot() * self::SLOT_STRIDE)
            + (self::token() * self::PORT_STRIDE)
            + $offset;
    }

    /**
     * A run- and worker-scoped path under the system temp directory.
     */
    public static function path(string $name): string
    {
        return sprintf(
            '%s/freedsx_%d_%d_%s',
            sys_get_temp_dir(),
            self::slot(),
            self::token(),
            $name,
        );
    }
}

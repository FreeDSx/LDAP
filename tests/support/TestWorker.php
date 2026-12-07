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

use RuntimeException;

use function getenv;
use function sprintf;
use function sys_get_temp_dir;

/**
 * Scopes the ports and files a test server uses to the run and worker running it.
 *
 * Spawned server processes inherit the environment, so they derive the same values as the test that started them.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class TestWorker
{
    /**
     * The environment variable naming the slot a run holds.
     */
    public const SLOT_VARIABLE = 'FREEDSX_TEST_SLOT';

    /**
     * Every port of the highest slot stays below the range systems hand out to outgoing connections.
     */
    public const SLOTS = 20;

    /**
     * The upstream a proxy test puts behind itself.
     */
    public const OFFSET_UPSTREAM = 1;

    /**
     * The provider a replication test reads from.
     */
    public const OFFSET_PROVIDER = 2;

    /**
     * The port a lone serial worker outside any slot has always listened on.
     */
    private const BASE_PORT = 10389;

    /**
     * Ports reserved per worker, leaving room for the upstream and provider a single test also spawns.
     */
    private const PORT_STRIDE = 10;

    /**
     * Workers a slot has ports for, counting the serial worker 0.
     */
    private const WORKERS_PER_SLOT = 100;

    /**
     * Ports reserved per slot.
     */
    private const SLOT_STRIDE = self::WORKERS_PER_SLOT * self::PORT_STRIDE;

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

    /**
     * The worker's port in the run's slot, at the offset given.
     *
     * @throws RuntimeException when a slotted run's worker would spill into the next slot's ports
     */
    public static function port(int $offset = 0): int
    {
        $slot = self::slot();
        $token = self::token();

        // Only a slotted run shares the range with neighbours; a probe outside one may pick any worker number.
        if ($slot > 0 && $token >= self::WORKERS_PER_SLOT) {
            throw new RuntimeException(sprintf(
                'Worker %d exceeds the %d workers a test slot has ports for; run with --processes=%d or fewer.',
                $token,
                self::WORKERS_PER_SLOT,
                self::WORKERS_PER_SLOT - 1,
            ));
        }

        return self::BASE_PORT
            + ($slot * self::SLOT_STRIDE)
            + ($token * self::PORT_STRIDE)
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

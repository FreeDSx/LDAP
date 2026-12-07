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

use function fclose;
use function flock;
use function fopen;
use function getenv;
use function proc_close;
use function proc_open;
use function sprintf;
use function sys_get_temp_dir;

/**
 * Runs PHP with the given arguments while holding a test slot that no other run on the machine holds.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class IsolatedTestRun
{
    /**
     * Slots a run may claim, which keeps every port below the range the system hands out to outgoing connections.
     */
    private const SLOTS = 50;

    /**
     * Runs the arguments under this PHP binary with the lowest free slot held throughout, returning the run's exit code.
     *
     * @param list<string> $phpArguments
     */
    public function run(array $phpArguments): int
    {
        [$slot, $lock] = $this->claimSlot();

        try {
            $process = proc_open(
                [PHP_BINARY, ...$phpArguments],
                [STDIN, STDOUT, STDERR],
                $pipes,
                null,
                [
                    ...getenv(),
                    TestWorker::SLOT_VARIABLE => (string) $slot,
                ],
            );

            if ($process === false) {
                throw new RuntimeException('The test run could not be started.');
            }

            return proc_close($process);
        } finally {
            flock(
                $lock,
                LOCK_UN,
            );
            fclose($lock);
        }
    }

    /**
     * The lowest slot no other run holds, with the lock that keeps it for this one until released or the process exits.
     *
     * @return array{int, resource}
     * @throws RuntimeException when every slot is held
     */
    private function claimSlot(): array
    {
        for ($slot = 1; $slot <= self::SLOTS; $slot++) {
            $lock = fopen(
                sprintf(
                    '%s/freedsx_test_slot_%d.lock',
                    sys_get_temp_dir(),
                    $slot,
                ),
                'c',
            );

            if ($lock === false) {
                continue;
            }
            if (flock($lock, LOCK_EX | LOCK_NB)) {
                return [$slot, $lock];
            }
            fclose($lock);
        }

        throw new RuntimeException(sprintf(
            'Every one of the %d test slots is held by another run.',
            self::SLOTS,
        ));
    }
}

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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use PHPUnit\Framework\Attributes\Group;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;

use function count;
use function substr_count;

use const SIGKILL;

#[Group('runner-twin-fiber')]
final class DirectorySettingsFiberTest extends DirectorySettingsTestCase
{
    private const WORKERS = 2;

    public function test_a_worker_started_after_a_reload_serves_the_limits_the_directory_holds(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $this->startServer(
            maxSearchSize: 0,
            keepStorage: false,
            extraArgs: ['--workers=' . self::WORKERS],
        );
        $this->changeMaxSearchSize('2');
        $workers = $this->workerPids();
        $output = $this->waitForServerOutputCount(
            'Server configuration reloaded',
            self::WORKERS,
        );

        foreach ($workers as $worker) {
            posix_kill(
                $worker,
                SIGKILL,
            );
            $output .= $this->waitForServerOutput(ServerLauncher::READY_MARKER);
        }
        $this->authenticateUser();

        // Each worker reloads once for the change, and its replacement does so as it starts.
        self::assertSame(
            [self::WORKERS, self::WORKERS * 2],
            [
                count($workers),
                substr_count(
                    $output,
                    'Server configuration reloaded',
                ),
            ],
        );
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::SIZE_LIMIT_EXCEEDED);

        $this->searchSeeded($this->ldapClient());
    }

    protected function serverArgs(): array
    {
        return [
            '--runner=fiber',
            '--storage=sqlite',
        ];
    }

    /**
     * @return list<int>
     */
    private function workerPids(): array
    {
        $pids = [];
        exec(
            sprintf(
                'pgrep -P %d -f %s',
                $this->serverPid(),
                escapeshellarg('freedsx: worker'),
            ),
            $pids,
        );

        return array_map(
            intval(...),
            $pids,
        );
    }
}

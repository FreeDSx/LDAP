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

use function array_map;
use function exec;
use function posix_kill;

use const SIGKILL;

#[Group('runner-twin-swoole')]
final class DirectorySettingsSwooleTest extends DirectorySettingsTestCase
{
    public function setUp(): void
    {
        $this->requireSwoole();

        parent::setUp();
    }

    public function test_a_worker_started_after_a_reload_serves_the_limits_the_directory_holds(): void
    {
        $this->startServer(
            maxSearchSize: 0,
            keepStorage: false,
            extraArgs: ['--workers=2'],
        );
        $this->changeMaxSearchSize('2');
        $workers = $this->workerPids();
        $this->waitForServerOutputCount(
            'Server configuration reloaded',
            2,
        );

        foreach ($workers as $worker) {
            posix_kill(
                $worker,
                SIGKILL,
            );
            $this->waitForServerOutput(ServerLauncher::READY_MARKER);
        }
        $this->authenticateUser();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::SIZE_LIMIT_EXCEEDED);

        $this->searchSeeded($this->ldapClient());
    }

    protected function serverArgs(): array
    {
        return [
            '--runner=swoole',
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
            'pgrep -P ' . $this->serverPid(),
            $pids,
        );

        return array_map(
            intval(...),
            $pids,
        );
    }
}

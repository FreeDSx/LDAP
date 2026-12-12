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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Swoole;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\ServerProtocolFactory;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\PooledServerRunner;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart\NoRestartBackoff;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\WorkerProcesses;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\WorkerFactory;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

final class ServerRunnerTest extends TestCase
{
    use RequiresExtensionsTrait;

    private WorkerFactory $workers;

    protected function setUp(): void
    {
        $factory = $this->createMock(ServerProtocolFactory::class);

        $this->workers = new WorkerFactory(
            configuration: new RunnerConfiguration(
                TestServerOptions::defaults(),
                $factory,
                static fn(ServerListenerOptionsInterface $options) => $factory,
                static function (ServerListenerOptionsInterface $options): void {},
            ),
            socketServerFactory: $this->createMock(SocketServerFactory::class),
        );
    }

    public function test_a_pool_refuses_to_run_a_single_worker(): void
    {
        $this->requireSwoole();

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessageMatches('/more than one worker/');

        new PooledServerRunner(
            $this->workers,
            1,
            $this->createMock(WorkerProcesses::class),
            new NoRestartBackoff(),
        );
    }
}

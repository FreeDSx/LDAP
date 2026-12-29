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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionSettings;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerStarter;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptNotStartedException;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptProcess;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptStarter;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class WorkerStarterTest extends TestCase
{
    private ScriptStarter&MockObject $scripts;

    protected function setUp(): void
    {
        $this->scripts = $this->createMock(ScriptStarter::class);
    }

    #[TestWith([67_108_864, '67108864'])]
    #[TestWith([null, null])]
    public function test_a_worker_gets_the_memory_limit_kept_for_it(
        ?int $limit,
        ?string $setting,
    ): void {
        $settings = [];
        $this->scripts
            ->expects(self::once())
            ->method('start')
            ->willReturnCallback(function (
                string $script,
                array $given,
            ) use (&$settings): ScriptProcess {
                self::assertFileExists($script);
                $settings = $given;

                return $this->createStub(ScriptProcess::class);
            });

        $this->starter($limit)->start();

        self::assertSame(
            $setting,
            $settings['memory_limit'] ?? null,
        );
    }

    public function test_a_worker_that_cannot_start_leaves_the_database_out_of_reach(): void
    {
        $this->scripts
            ->method('start')
            ->willThrowException(new ScriptNotStartedException('Too many open files'));

        try {
            $this->starter(null)->start();
            self::fail('Expected the start to fail.');
        } catch (QueryException $e) {
            self::assertSame(
                [QueryException::NOT_CONNECTED],
                $e->errorInfo,
            );
            self::assertStringEndsWith(
                'Too many open files',
                $e->getMessage(),
            );
        }
    }

    private function starter(?int $memoryLimit): WorkerStarter
    {
        return new WorkerStarter(
            ConnectionSettings::of(PdoConfig::forSqlite(':memory:')),
            $this->scripts,
            $memoryLimit,
        );
    }
}

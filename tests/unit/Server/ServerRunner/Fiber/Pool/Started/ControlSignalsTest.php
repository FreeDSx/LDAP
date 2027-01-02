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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started;

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\ControlConnection;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\ControlSignals;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\FiberSocketRuntime;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\EventLoopStoppableSleeper;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\SocketPair;

use function fclose;

final class ControlSignalsTest extends TestCase
{
    public function test_a_lost_pool_is_noticed_while_the_connection_to_it_stays_open(): void
    {
        $loop = EventLoop::create();
        $tasks = new EventLoopTaskSpawner($loop);
        [$endOfPool, $endOfProcess] = SocketPair::open();
        $connection = new ControlConnection(new Socket(
            $endOfProcess,
            (new SocketOptions())
                ->setIo((new FiberSocketRuntime($loop))->io())
                ->setTimeoutRead(0),
        ));
        $subject = new ControlSignals(
            $connection,
            SharedFile::create(),
            $tasks,
            new EventLoopStoppableSleeper($loop),
        );

        $shutdowns = [];
        $tasks->runLoop(static function () use ($subject, $loop, &$shutdowns): void {
            $subject->listen(
                static function (array $cause) use (&$shutdowns): void {
                    $shutdowns[] = $cause;
                },
                static function (): void {},
            );
            $loop->sleep(0.0);
            $subject->endWait();
        });
        fclose($endOfPool);

        self::assertSame(
            [['reason' => 'pool_gone']],
            $shutdowns,
        );
    }
}

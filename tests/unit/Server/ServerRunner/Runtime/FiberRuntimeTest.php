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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Runtime;

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Initialization\Requirement\FiberRoleRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\RunnerExtensionsRequirement;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ReloadRequester;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\FiberRuntime;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class FiberRuntimeTest extends TestCase
{
    private ReloadRequester $reloadRequester;

    private FiberRuntime $subject;

    protected function setUp(): void
    {
        $this->subject = $this->runtime(isWindows: false);
    }

    public function test_it_requires_a_role_that_connects_to_no_other_server(): void
    {
        $options = TestServerOptions::defaults();

        self::assertEquals(
            [new FiberRoleRequirement($options)],
            $this->subject->requirements($options),
        );
    }

    public function test_it_also_requires_the_sockets_extension_on_windows(): void
    {
        $options = TestServerOptions::defaults();

        self::assertEquals(
            [
                new FiberRoleRequirement($options),
                new RunnerExtensionsRequirement(
                    ['sockets'],
                    'The Fiber runner needs the sockets extension on Windows. Add "extension=sockets" to your php.ini.',
                ),
            ],
            $this->runtime(isWindows: true)->requirements($options),
        );
    }

    public function test_each_stoppable_sleeper_is_a_new_one(): void
    {
        self::assertNotSame(
            $this->subject->stoppableSleeper(),
            $this->subject->stoppableSleeper(),
        );
    }

    public function test_every_reload_goes_through_the_requester_the_server_listens_to(): void
    {
        self::assertSame(
            $this->reloadRequester,
            $this->subject->reloadRequester(),
        );
    }

    private function runtime(bool $isWindows): FiberRuntime
    {
        $php = $this->createMock(PhpRuntime::class);
        $php
            ->method('isWindows')
            ->willReturn($isWindows);
        $loop = EventLoop::create();
        $tasks = new EventLoopTaskSpawner($loop);
        $this->reloadRequester = new ReloadRequester($tasks);

        return new FiberRuntime(
            $loop,
            $tasks,
            $this->reloadRequester,
            $php,
        );
    }
}

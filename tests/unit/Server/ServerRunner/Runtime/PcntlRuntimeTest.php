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

use FreeDSx\Ldap\Server\Initialization\Requirement\RunnerExtensionsRequirement;
use FreeDSx\Ldap\Server\ServerRunner\Pcntl\OwnerReloadRequester;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\PcntlRuntime;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function posix_getpid;

final class PcntlRuntimeTest extends TestCase
{
    use RequiresExtensionsTrait;

    private PcntlRuntime $subject;

    protected function setUp(): void
    {
        $this->subject = new PcntlRuntime();
    }

    public function test_it_requires_only_the_process_control_extensions(): void
    {
        self::assertEquals(
            [
                new RunnerExtensionsRequirement(
                    ['pcntl', 'posix'],
                    'The pcntl and posix extensions are required to fork and manage child processes. '
                    . 'Use the Fiber runner on Windows.',
                ),
            ],
            $this->subject->requirements(TestServerOptions::defaults()),
        );
    }

    public function test_it_requests_a_reload_from_the_process_that_first_asked_for_the_requester(): void
    {
        $this->requirePosix();

        $requester = $this->subject->reloadRequester();

        self::assertEquals(
            new OwnerReloadRequester(posix_getpid()),
            $requester,
        );
        self::assertSame(
            $requester,
            $this->subject->reloadRequester(),
        );
    }

    public function test_each_stoppable_sleeper_is_a_new_one(): void
    {
        self::assertNotSame(
            $this->subject->stoppableSleeper(),
            $this->subject->stoppableSleeper(),
        );
    }
}

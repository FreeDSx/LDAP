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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Runtime\Process;

use FreeDSx\Ldap\Server\ServerRunner\Pcntl\OwnerReloadRequester;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Process\PcntlProcessRuntime;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function posix_getpid;

final class PcntlProcessRuntimeTest extends TestCase
{
    use RequiresExtensionsTrait;

    public function test_it_requests_a_reload_from_the_process_that_first_asked_for_the_requester(): void
    {
        $this->requirePosix();

        $subject = new PcntlProcessRuntime();
        $requester = $subject->reloadRequester();

        self::assertEquals(
            new OwnerReloadRequester(posix_getpid()),
            $requester,
        );
        self::assertSame(
            $requester,
            $subject->reloadRequester(),
        );
    }
}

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

use FreeDSx\Ldap\Server\ServerRunner\Swoole\WorkerReloadRequester;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\RecordingProcessControl;

use function getmypid;

use const SIGHUP;

final class WorkerReloadRequesterTest extends TestCase
{
    use RequiresExtensionsTrait;

    protected function setUp(): void
    {
        $this->requireSwoole();
    }

    public function test_it_sends_the_reload_signal_to_the_worker_it_runs_in(): void
    {
        $processes = new RecordingProcessControl();

        (new WorkerReloadRequester($processes))->request();

        self::assertSame(
            [[getmypid(), SIGHUP]],
            $processes->signals,
        );
    }
}

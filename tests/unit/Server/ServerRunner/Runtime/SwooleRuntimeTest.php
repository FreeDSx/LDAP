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
use FreeDSx\Ldap\Server\Initialization\Requirement\SwooleClientCertificatesRequirement;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\SwooleRuntime;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SwooleRuntimeTest extends TestCase
{
    private SwooleRuntime $subject;

    protected function setUp(): void
    {
        $this->subject = new SwooleRuntime();
    }

    public function test_it_requires_its_extension_and_a_listener_that_verifies_no_client_certificates(): void
    {
        $options = TestServerOptions::defaults();

        self::assertEquals(
            [
                new RunnerExtensionsRequirement(
                    ['swoole'],
                    'The Swoole extension is required to use the Swoole runner.',
                ),
                new SwooleClientCertificatesRequirement($options),
            ],
            $this->subject->requirements($options),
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

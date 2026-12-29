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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Config\ClientCertificates;
use FreeDSx\Ldap\Server\Initialization\Requirement\SwooleClientCertificatesRequirement;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SwooleClientCertificatesRequirementTest extends TestCase
{
    private ServerOptions $options;

    private SwooleClientCertificatesRequirement $subject;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::defaults();
        $this->subject = new SwooleClientCertificatesRequirement($this->options);
    }

    public function test_the_swoole_runner_is_refused_even_when_client_certificates_are_optional(): void
    {
        $this->options->getNetworkConfig()->setClientCertificates(ClientCertificates::Optional);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The Swoole runner cannot verify client certificates.');

        $this->subject->assertMet();
    }

    public function test_the_swoole_runner_is_met_without_client_certificates(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertMet();
    }
}

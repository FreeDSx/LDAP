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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Initialization\Advisory\CleartextBindAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class CleartextBindAdvisoryTest extends TestCase
{
    private ServerOptions $options;

    private CleartextBindAdvisory $subject;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::defaults();
        $this->subject = new CleartextBindAdvisory($this->options);
    }

    public function test_it_warns_when_a_plaintext_listener_accepts_credential_binds(): void
    {
        self::assertEquals(
            [InitializationWarning::cleartextBindsAllowed()],
            $this->subject->warnings(),
        );
    }

    public function test_it_does_not_warn_when_confidentiality_is_required(): void
    {
        $this->options->setRequireConfidentiality(ConfidentialityRequirement::CredentialBind);

        self::assertSame(
            [],
            $this->subject->warnings(),
        );
    }

    public function test_it_does_not_warn_on_a_unix_socket(): void
    {
        $this->options->setNetworkConfig((new NetworkConfig())->setTransport('unix'));

        self::assertSame(
            [],
            $this->subject->warnings(),
        );
    }

    public function test_it_does_not_warn_for_an_ldaps_listener(): void
    {
        $this->options->setNetworkConfig((new NetworkConfig())->setUseSsl(true));

        self::assertSame(
            [],
            $this->subject->warnings(),
        );
    }
}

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

namespace Tests\Integration\FreeDSx\Ldap\Security;

use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ExternalOptions;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;

/**
 * A client certificate an operator mapped to the provider's own registration, which is no identity to bind as.
 */
final class NodeExternalSaslTest extends ServerTestCase
{
    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                '--tls=ldaps',
                '--external',
                '--external-identity=cn=' . SyncOptionGroup::PROVIDER_ID . ',' . ConfigDn::Nodes->value,
            ],
        );
    }

    public function test_an_external_bind_with_a_certificate_mapped_to_a_node_is_refused(): void
    {
        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->certificateClient()->bindSasl(
            new ExternalOptions(),
            MechanismName::EXTERNAL,
        );
    }
}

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
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

use function array_values;
use function sprintf;

/**
 * A manager with no password, reached only by the client certificate an operator mapped to it and enrolled offline.
 */
final class ManagerExternalSaslTest extends ServerTestCase
{
    private FlagFile $enrollment;

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->enrollment = FlagFile::create(sprintf(
            <<<LDIF
                dn: %s
                changetype: modify
                add: freeDSxCertificateFingerprint
                freeDSxCertificateFingerprint: %s
                -
                LDIF,
            AuthOptionGroup::MANAGER_DN,
            TestCertificate::User->fingerprint(),
        ));

        // The first start stores the manager that the change is then replayed onto.
        $this->startServer();
        $this->startServer(
            '--keep-db',
            '--changes=' . $this->enrollment->path,
        );
    }

    public function tearDown(): void
    {
        parent::tearDown();

        $this->enrollment->remove();
    }

    public function test_an_external_bind_with_the_mapped_certificate_is_the_privileged_manager(): void
    {
        $client = $this->certificateClient();
        $client->bindSasl(
            new ExternalOptions(),
            MechanismName::EXTERNAL,
        );

        try {
            self::assertSame(
                ['dn:' . AuthOptionGroup::MANAGER_DN, ConfigDn::Password->value],
                [
                    $client->whoami(),
                    $client->read(ConfigDn::Password->value)?->getDn()->toString(),
                ],
            );
        } finally {
            $client->unbind();
        }
    }

    public function test_a_manager_with_no_password_cannot_simple_bind(): void
    {
        $client = $this->certificateClient();
        $client->bindSasl(
            new ExternalOptions(),
            MechanismName::EXTERNAL,
        );

        try {
            $manager = $client->read(
                AuthOptionGroup::MANAGER_DN,
                ['userPassword'],
            );
        } finally {
            $client->unbind();
        }

        self::assertNotNull($manager);
        self::assertFalse($manager->has('userPassword'));

        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->certificateClient()->bind(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );
    }

    private function startServer(string ...$extraArgs): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--tls=ldaps',
                '--external',
                '--external-identity=' . AuthOptionGroup::MANAGER_DN,
                ...array_values($extraArgs),
            ],
        );
    }
}

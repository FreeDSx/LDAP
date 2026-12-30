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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Protocol\Authorization\AuthzIdResolver;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder\ExternalMechanismOptionsBuilder;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NoCredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Config\ClientCertificates;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateEnrollment;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateRefusals;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\ExternalCredentialMapperInterface;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ExternalOptions;
use FreeDSx\Socket\Tls\Certificate;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Protocol\ProxyTargetPolicyFixture;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

final class ExternalMechanismOptionsBuilderTest extends TestCase
{
    private const CERT_DN = 'cn=client,dc=example,dc=com';

    private AccessControlInterface&MockObject $accessControl;

    private ReadBackendInterface&MockObject $backend;

    private AuthzIdResolver $authzIdResolver;

    protected function setUp(): void
    {
        $this->accessControl = $this->createMock(AccessControlInterface::class);
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $this->authzIdResolver = new AuthzIdResolver(
            new ProxyGrant(
                $this->accessControl,
                new ManagerElevation(),
            ),
            $this->backend,
            $this->createMock(BindNameResolverInterface::class),
            new AttributeTypeSpelling(SchemaResource::Core->load()),
            new EventLogger(
                new RecordingLogger(),
                EventLogPolicy::all(),
            ),
            new NoCredentialPolicyGate(),
            ProxyTargetPolicyFixture::policy(),
        );
    }

    public function test_it_requires_an_encrypted_connection(): void
    {
        $validate = $this->validateClosure($this->builder(
            encrypted: false,
            validateCert: true,
            certificate: null,
            mapped: null,
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INAPPROPRIATE_AUTHENTICATION);

        $validate(null);
    }

    public function test_it_requires_certificate_validation_to_be_enabled(): void
    {
        $validate = $this->validateClosure($this->builder(
            encrypted: true,
            validateCert: false,
            certificate: null,
            mapped: null,
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INAPPROPRIATE_AUTHENTICATION);

        $validate(null);
    }

    public function test_it_requires_a_presented_certificate(): void
    {
        $validate = $this->validateClosure($this->builder(
            encrypted: true,
            validateCert: true,
            certificate: null,
            mapped: null,
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INAPPROPRIATE_AUTHENTICATION);

        $validate(null);
    }

    public function test_it_fails_when_the_mapper_rejects_the_certificate(): void
    {
        $validate = $this->validateClosure($this->builder(
            encrypted: true,
            validateCert: true,
            certificate: TestCertificate::User->certificate(),
            mapped: null,
        ));

        self::assertFalse($validate(null));
    }

    public function test_it_resolves_the_certificate_identity(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(Entry::fromArray(
                self::CERT_DN,
                ['freeDSxCertificateFingerprint' => [TestCertificate::User->fingerprint()]],
            ));

        $builder = $this->builder(
            encrypted: true,
            validateCert: true,
            certificate: TestCertificate::User->certificate(),
            mapped: AuthzId::fromDn(new Dn(self::CERT_DN)),
        );

        // The authzid (if any) is honored later by the SASL exchange, not here.
        self::assertTrue($this->validateClosure($builder)(null));
        self::assertSame(
            self::CERT_DN,
            $builder->getResolvedDn()?->toString(),
        );
    }

    public function test_a_certificate_the_entry_does_not_hold_fails_without_naming_the_account(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::CERT_DN)));

        $builder = $this->builder(
            encrypted: true,
            validateCert: true,
            certificate: TestCertificate::User->certificate(),
            mapped: AuthzId::fromDn(new Dn(self::CERT_DN)),
        );

        self::assertSame(
            [false, null, null],
            [
                $this->validateClosure($builder)(null),
                $builder->getResolvedDn(),
                $builder->getUsername(),
            ],
        );
    }

    private function builder(
        bool $encrypted,
        bool $validateCert,
        ?Certificate $certificate,
        ?AuthzId $mapped,
    ): ExternalMechanismOptionsBuilder {
        $queue = $this->createMock(ServerQueue::class);
        $queue->method('isEncrypted')
            ->willReturn($encrypted);
        $queue->method('peerCertificate')
            ->willReturn($certificate);

        $mapper = $this->createMock(ExternalCredentialMapperInterface::class);
        $mapper->method('map')
            ->willReturn($mapped);

        return new ExternalMechanismOptionsBuilder(
            $queue,
            new ServerOptions(
                TestServerOptions::database(TestServerOptions::transientStorage()),
                networkConfig: (new NetworkConfig())->setClientCertificates(
                    $validateCert ? ClientCertificates::Optional : ClientCertificates::None,
                ),
            ),
            $mapper,
            $this->authzIdResolver,
            new CertificateEnrollment(
                new AuthSettings(),
                new CertificateRefusals(new EventLogger(null)),
            ),
        );
    }

    /**
     * @return Closure(?string): bool
     */
    private function validateClosure(ExternalMechanismOptionsBuilder $builder): Closure
    {
        $options = $builder->buildOptions(
            null,
            MechanismName::EXTERNAL,
        );
        if (!$options instanceof ExternalOptions) {
            self::fail('Expected ExternalOptions to be built.');
        }

        $validate = $options->getValidate();
        if ($validate === null) {
            self::fail('Expected a validate closure to be set.');
        }

        return $validate;
    }
}

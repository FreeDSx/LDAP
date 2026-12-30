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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\Certificate;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateRefusals;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\GuardedCredentialMapper;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\SubjectDnCredentialMapper;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\CertificateBuilder;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

final class GuardedCredentialMapperTest extends TestCase
{
    private RecordingLogger $logger;

    private GuardedCredentialMapper $subject;

    protected function setUp(): void
    {
        $this->logger = new RecordingLogger();
        $this->subject = new GuardedCredentialMapper(
            new SubjectDnCredentialMapper(),
            new CertificateRefusals(new EventLogger(
                $this->logger,
                EventLogPolicy::all(),
            )),
        );
    }

    public function test_a_readable_certificate_maps_as_it_does_without_the_guard(): void
    {
        self::assertSame(
            [
                (new SubjectDnCredentialMapper())->map(TestCertificate::User->certificate())?->toString(),
                [],
            ],
            [
                $this->subject->map(TestCertificate::User->certificate())?->toString(),
                $this->logger->events(),
            ],
        );
    }

    public function test_a_certificate_whose_name_cannot_be_read_is_refused_with_the_reason(): void
    {
        $certificate = (new CertificateBuilder())
            ->addToSubject(
                AttributeTypeOid::OID_CN,
                Asn1::utf8String("client\0"),
            )
            ->build();

        self::assertSame(
            [
                null,
                ['unreadable_name'],
                [$certificate->getFingerprint()],
            ],
            [
                $this->subject->map($certificate),
                $this->logger->valuesOf(
                    ServerEvent::CertificateRefused,
                    EventContext::REASON,
                ),
                $this->logger->valuesOf(
                    ServerEvent::CertificateRefused,
                    EventContext::FINGERPRINT,
                ),
            ],
        );
    }
}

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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateEnrollment;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateRefusals;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

final class CertificateEnrollmentTest extends TestCase
{
    private const USER_DN = 'cn=extuser,dc=foo,dc=bar';

    private RecordingLogger $logger;

    private CertificateEnrollment $subject;

    protected function setUp(): void
    {
        $this->logger = new RecordingLogger();
        $this->subject = $this->enrollment(new AuthSettings());
    }

    public function test_an_entry_admits_each_certificate_it_holds_a_fingerprint_of(): void
    {
        $entry = $this->entryHolding(
            TestCertificate::Nobody->fingerprint(),
            TestCertificate::User->fingerprint(),
        );

        self::assertSame(
            [true, true, []],
            [
                $this->subject->admits(
                    TestCertificate::User->certificate(),
                    $entry,
                ),
                $this->subject->admits(
                    TestCertificate::Nobody->certificate(),
                    $entry,
                ),
                $this->logger->events(),
            ],
        );
    }

    public function test_an_entry_without_a_fingerprint_admits_a_certificate_when_none_is_required(): void
    {
        self::assertTrue(
            $this->enrollment(new AuthSettings(requireCertificateFingerprint: false))->admits(
                TestCertificate::User->certificate(),
                $this->entryHolding(),
            ),
        );
    }

    public function test_a_fingerprint_under_an_option_does_not_admit_its_certificate(): void
    {
        self::assertFalse($this->subject->admits(
            TestCertificate::User->certificate(),
            Entry::fromArray(
                self::USER_DN,
                ['freeDSxCertificateFingerprint;x-old' => TestCertificate::User->fingerprint()],
            ),
        ));
    }

    /**
     * @param list<string> $fingerprints
     */
    #[DataProvider('refusedFingerprintProvider')]
    public function test_a_refusal_is_recorded_with_the_entry_the_reason_and_the_fingerprint(
        array $fingerprints,
        bool $isRequired,
        string $reason,
    ): void {
        $admitted = $this->enrollment(new AuthSettings(requireCertificateFingerprint: $isRequired))->admits(
            TestCertificate::User->certificate(),
            $this->entryHolding(...$fingerprints),
        );

        self::assertSame(
            [
                false,
                [self::USER_DN],
                [$reason],
                [TestCertificate::User->fingerprint()],
            ],
            [
                $admitted,
                $this->logger->valuesOf(
                    ServerEvent::CertificateRefused,
                    EventContext::DN,
                ),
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

    /**
     * @return iterable<string, array{list<string>, bool, string}>
     */
    public static function refusedFingerprintProvider(): iterable
    {
        yield 'none where one is required' => [
            [],
            true,
            'no_fingerprint',
        ];
        yield 'another certificate' => [
            [TestCertificate::Nobody->fingerprint()],
            true,
            'other_fingerprint',
        ];
        yield 'another certificate where none is required' => [
            [TestCertificate::Nobody->fingerprint()],
            false,
            'other_fingerprint',
        ];
        yield 'an unusable value where none is required' => [
            ['not a fingerprint'],
            false,
            'other_fingerprint',
        ];
    }

    private function enrollment(AuthSettings $settings): CertificateEnrollment
    {
        return new CertificateEnrollment(
            $settings,
            new CertificateRefusals(new EventLogger(
                $this->logger,
                EventLogPolicy::all(),
            )),
        );
    }

    private function entryHolding(string ...$fingerprints): Entry
    {
        return Entry::fromArray(
            self::USER_DN,
            $fingerprints === []
                ? []
                : ['freeDSxCertificateFingerprint' => $fingerprints],
        );
    }
}

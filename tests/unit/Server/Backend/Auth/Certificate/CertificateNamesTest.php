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
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Ldap\Exception\UnreadableCertificateException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateNames;
use FreeDSx\Ldap\Server\Config\Stored\CertificateName;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\CertificateBuilder;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

final class CertificateNamesTest extends TestCase
{
    private CertificateNames $subject;

    protected function setUp(): void
    {
        $this->subject = CertificateNames::of(TestCertificate::Named->certificate());
    }

    #[DataProvider('nameProvider')]
    public function test_it_reads_each_kind_of_name(
        CertificateName $name,
        string $value,
    ): void {
        self::assertSame(
            [$value],
            $this->subject->getValues($name),
        );
    }

    /**
     * @return iterable<string, array{CertificateName, string}>
     */
    public static function nameProvider(): iterable
    {
        yield 'common name' => [
            CertificateName::CommonName,
            'Alice Smith',
        ];
        yield 'user id beside another attribute' => [
            CertificateName::UserId,
            'alice',
        ];
        yield 'email' => [
            CertificateName::Email,
            'alice@example.com',
        ];
        yield 'user principal name' => [
            CertificateName::UserPrincipalName,
            'alice@corp.example.com',
        ];
        yield 'DNS name' => [
            CertificateName::DnsName,
            'laptop.example.com',
        ];
    }

    public function test_the_subject_and_issuer_are_given_in_ldap_order(): void
    {
        self::assertSame(
            [
                'cn=Alice Smith,ou=Sales+uid=alice,o=Acme,ou=People,dc=com',
                'cn=FreeDSx Test External CA',
            ],
            [
                $this->subject->getSubject()->toString(),
                $this->subject->getIssuer()->toString(),
            ],
        );
    }

    public function test_an_address_that_reads_like_two_is_one(): void
    {
        self::assertSame(
            ['mallory@example.com, email:alice@example.com'],
            CertificateNames::of(TestCertificate::Forged->certificate())->getValues(CertificateName::Email),
        );
    }

    public function test_a_certificate_without_alternative_names_has_none(): void
    {
        self::assertSame(
            [],
            CertificateNames::of(TestCertificate::User->certificate())->getValues(CertificateName::Email),
        );
    }

    public function test_a_certificate_without_a_version_is_read(): void
    {
        $names = CertificateNames::of(
            (new CertificateBuilder())
                ->addToSubject(
                    AttributeTypeOid::OID_CN,
                    Asn1::utf8String('alice'),
                )
                ->inFirstVersion()
                ->build(),
        );

        self::assertSame(
            [
                'cn=alice',
                'cn=Test Issuer',
                [],
            ],
            [
                $names->getSubject()->toString(),
                $names->getIssuer()->toString(),
                $names->getValues(CertificateName::Email),
            ],
        );
    }

    public function test_an_email_address_in_a_subject_is_named_and_an_unknown_type_keeps_its_oid(): void
    {
        $names = CertificateNames::of(
            (new CertificateBuilder())
                ->addToSubject(
                    '2.5.4.5',
                    Asn1::printableString('42'),
                )
                ->addToSubject(
                    '1.2.840.113549.1.9.1',
                    Asn1::ia5String('alice@example.com'),
                )
                ->build(),
        );

        self::assertSame(
            'emailAddress=alice@example.com,2.5.4.5=42',
            $names->getSubject()->toString(),
        );
    }

    public function test_a_subject_with_an_empty_part_is_refused(): void
    {
        $names = CertificateNames::of(
            (new CertificateBuilder())
                ->addEmptyPartToSubject()
                ->addToSubject(
                    AttributeTypeOid::OID_CN,
                    Asn1::utf8String('config'),
                )
                ->build(),
        );

        $this->expectException(UnreadableCertificateException::class);

        $names->getSubject();
    }

    public function test_alternative_names_marked_critical_are_read(): void
    {
        $names = CertificateNames::of(
            (new CertificateBuilder())
                ->addEmail(
                    'alice@example.com',
                    isCritical: true,
                )
                ->build(),
        );

        self::assertSame(
            ['alice@example.com'],
            $names->getValues(CertificateName::Email),
        );
    }

    public function test_a_certificate_that_repeats_its_alternative_names_is_refused(): void
    {
        $certificate = (new CertificateBuilder())
            ->addEmail('mallory@example.com')
            ->addEmail('alice@example.com')
            ->build();

        $this->expectException(UnreadableCertificateException::class);

        CertificateNames::of($certificate);
    }

    /**
     * @param AbstractType<mixed> $value
     */
    #[DataProvider('unreadableValueProvider')]
    public function test_a_value_that_cannot_be_read_safely_is_refused(AbstractType $value): void
    {
        $names = CertificateNames::of(
            (new CertificateBuilder())
                ->addToSubject(
                    AttributeTypeOid::OID_CN,
                    $value,
                )
                ->build(),
        );

        $this->expectException(UnreadableCertificateException::class);

        $names->getValues(CertificateName::CommonName);
    }

    /**
     * @return iterable<string, array{AbstractType<mixed>}>
     */
    public static function unreadableValueProvider(): iterable
    {
        yield 'a null byte' => [Asn1::utf8String("ad\0min")];
        yield 'a line break' => [Asn1::utf8String("ad\nmin")];
        yield 'a zero width space' => [Asn1::utf8String("ad\u{200B}min")];
        yield 'a soft hyphen' => [Asn1::utf8String("ad\u{00AD}min")];
        yield 'no characters' => [Asn1::utf8String('')];
        yield 'a two byte string' => [Asn1::bmpString("\0a\0d\0m\0i\0n")];
        yield 'a string of an unknown character set' => [Asn1::teletexString('admin')];
        yield 'more than ASCII in an ASCII string' => [Asn1::ia5String("adm\u{00ED}n")];
    }

    public function test_an_email_holding_a_null_byte_is_refused(): void
    {
        $names = CertificateNames::of(
            (new CertificateBuilder())
                ->addEmail("alice@example.com\0.evil.example")
                ->build(),
        );

        $this->expectException(UnreadableCertificateException::class);

        $names->getValues(CertificateName::Email);
    }

    /**
     * @param AbstractType<mixed> $value
     */
    #[DataProvider('unreadablePrincipalNameProvider')]
    public function test_a_principal_name_that_is_not_text_is_refused(AbstractType $value): void
    {
        $names = CertificateNames::of(
            (new CertificateBuilder())
                ->addPrincipalName($value)
                ->build(),
        );

        $this->expectException(UnreadableCertificateException::class);

        $names->getValues(CertificateName::UserPrincipalName);
    }

    /**
     * @return iterable<string, array{AbstractType<mixed>}>
     */
    public static function unreadablePrincipalNameProvider(): iterable
    {
        yield 'a number' => [Asn1::integer(1)];
        yield 'invalid UTF-8' => [Asn1::utf8String("alice\xFF@corp.example.com")];
    }

    public function test_a_name_is_read_beside_another_that_cannot_be(): void
    {
        $names = CertificateNames::of(
            (new CertificateBuilder())
                ->addToSubject(
                    AttributeTypeOid::OID_O,
                    Asn1::teletexString('Acme'),
                )
                ->addEmail('alice@example.com')
                ->build(),
        );

        self::assertSame(
            ['alice@example.com'],
            $names->getValues(CertificateName::Email),
        );
    }
}

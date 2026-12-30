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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\Authorization\AuthzIdType;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\SubjectDnCredentialMapper;
use FreeDSx\Socket\Tls\Certificate;
use OpenSSLCertificate;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\CertificateBuilder;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

final class SubjectDnCredentialMapperTest extends TestCase
{
    /**
     * Throwaway self-signed cert: openssl req -x509 -subj "/C=US/O=Acme/CN=foo".
     */
    private const COCN_PEM = <<<'PEM'
        -----BEGIN CERTIFICATE-----
        MIIDNTCCAh2gAwIBAgIUW3+8Qyj/TsLNxg/Pdob8sf+1ahMwDQYJKoZIhvcNAQEL
        BQAwKjELMAkGA1UEBhMCVVMxDTALBgNVBAoMBEFjbWUxDDAKBgNVBAMMA2ZvbzAe
        Fw0yNjA2MDcyMzAwNThaFw0yNjA2MDgyMzAwNThaMCoxCzAJBgNVBAYTAlVTMQ0w
        CwYDVQQKDARBY21lMQwwCgYDVQQDDANmb28wggEiMA0GCSqGSIb3DQEBAQUAA4IB
        DwAwggEKAoIBAQDpS41EGltCjOdAeb46+NOcmP8TfitevD0msXl4aVoilhZPcr17
        go4VDGVVovHb9Ji3YtPs56rmEp/YxRTjy6uNvu4Uig2g1Iis3JjAEcz0NjiZPs4E
        6NENAvk4Y6/HvjK50w3yokUuZCGXuZfnDlR9PUr584/IylM3F3rjlCu5Cr05Dx5a
        /ci70zD7gJx+qFCc7XEy97fRr4qOFtIPkC+WSub7Oow0az91I9zuulUkGhFWQbdQ
        agOB3tZwod2ODW5MCiFCkssh1mG5mL8mUAbUrMspdQIU9TC3TL7my38S2bK0utr2
        +593aANAvN5guf2FU+10DcFYIpF115lpVOOLAgMBAAGjUzBRMB0GA1UdDgQWBBRs
        QIbfOVWmdTjl5vMYM8nYSiNeGTAfBgNVHSMEGDAWgBRsQIbfOVWmdTjl5vMYM8nY
        SiNeGTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQDeXWPNUuqd
        EeUJeeCRZoKECOaGeZWoQuAeR5QffVjaCo8hS6JMD22p12HDz86ztLtilxgm43Cm
        l6RBL6QHCsDD5fReG8j7a8qRGx40aARzr6Z0orhl1/+TAvqJ21q/3f/qrJT/DFTi
        k2sIE5nvoYYDqdEzh8TgnK0VIKF6YqzK0Ix0NutvTUuHtBDiwFY7D++HJYsdtIEh
        NlC3t0UcRFnz+qrN7xYGcry1IDUfVcVOKJ6ISquqfx9/wMiw92CFQtJ7onridIkt
        BLiKOmEoCGr4yeu7QTR/N+DTRnyAqSHflCfy5V+WhKq0htIdI2K7ktyn91kZGnmX
        WpavO+u42dau
        -----END CERTIFICATE-----
        PEM;

    /**
     * Throwaway self-signed cert: openssl req -x509 -subj "/CN=config/CN=manager".
     */
    private const MANAGER_PEM = <<<'PEM'
        -----BEGIN CERTIFICATE-----
        MIIDBjCCAe6gAwIBAgIUNGYCI2hevLTRpTLmgHAZFy7Yd5kwDQYJKoZIhvcNAQEL
        BQAwIzEPMA0GA1UEAwwGY29uZmlnMRAwDgYDVQQDDAdtYW5hZ2VyMB4XDTI2MTIx
        MDIxNDIxN1oXDTI2MTIxMTIxNDIxN1owIzEPMA0GA1UEAwwGY29uZmlnMRAwDgYD
        VQQDDAdtYW5hZ2VyMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzFXu
        IgOu/+L+W3w/kBr7WdMufH+3hxuvVD3DCdch8L4ejKPg/wZz99hfIf4zwQGgUH/J
        3Mp5byjDNRQzl9F8d6x122mlCAkEdjf4rhH8B5RYizLjOQG6nDUX59FJz3ddDzMU
        o7xQOj3FNeNDc94zNQdTOyIdqgn6Aps8GqPpCMjzUrOQalitE0dNvXkY2yirn69D
        Y1okyXBCvpdsW5kH6jTTKjGVYrBGBt5ZqT/AUsD6EQOReLxI7e6+1UI6NxZ/je/+
        SqNvS4GHUELlrcQlGCMyPHXfsPm9MxrliD3AQg8lKpRS1ieiOak5TX/3Ek0RIKnG
        qzqRnDVD1wbb9OvSrwIDAQABozIwMDAdBgNVHQ4EFgQUnDT7jVAuxi7wAqaseEBr
        ZwOd020wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEATUovKLbs
        Tzsarwxmyk+33Rav9f/FuosInWZXItLvZLRVeSCTHBuA9rooavlxLs7JbBSxBoKy
        uEZP5n8N/oG9kA2Z95WK6GWvj/E8+1w22cpQojRgfLSusHt03y1JVWZONNPcdBYZ
        Cw/McagA/qbB5+U/jxNYA7d8JS3yKMCw4wanYxBfb8Ewd4A2ZkKllL0cmNslEajR
        LQLKj7+dcSQsfoC0C9RTMJE9EbMthhyKFy52vhQ4Nna6obAnXm4hi9zO5oyrP+kV
        W2k1KUETR1srnAS4TaU0s7V8v1je6cxpPKqua9/BQleXrSfiPat8Tuyd9b///OhI
        ypbYWBlGs/iycQ==
        -----END CERTIFICATE-----
        PEM;

    /**
     * Throwaway self-signed cert: openssl req -x509 -subj "/DC=com/DC=example/CN=bar".
     */
    private const DC_PEM = <<<'PEM'
        -----BEGIN CERTIFICATE-----
        MIIDWTCCAkGgAwIBAgIULi/f0ddOMTGz2lCfRHhhnW0jgJAwDQYJKoZIhvcNAQEL
        BQAwPDETMBEGCgmSJomT8ixkARkWA2NvbTEXMBUGCgmSJomT8ixkARkWB2V4YW1w
        bGUxDDAKBgNVBAMMA2JhcjAeFw0yNjA2MDcyMzAwNThaFw0yNjA2MDgyMzAwNTha
        MDwxEzARBgoJkiaJk/IsZAEZFgNjb20xFzAVBgoJkiaJk/IsZAEZFgdleGFtcGxl
        MQwwCgYDVQQDDANiYXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDB
        bzaeSLulCbgl7eqdBx/o5C11L0JScSv1NuDK3h+6QJ65tPHzEeIM/K5ZVzkw5HlP
        3rcaqYQtSAy5pYMUttoj7kzzKRGRg97d475qPFm9wtMbTTHfPzDOSuvbQdhzWcYT
        Upw3sgYhFG9GTUveAc5wp7KhaQLnCZDWbO+Gwt0UTEoO/nu4tfrxdUWh2uqoL2uH
        mVZ7J3mYeLQQV5H1T3FTbPM0lV66H0QZwnvCa8rZ8MKqoxDqgvP6C0l64ikcM0Rl
        MS187XKksHsgDdmC9Qs1k5l5X0Joy3GXzRHSzaz1p0b2v3n9Xb1oZE2KQuj729SC
        Pln/8Kmf9SuNbzKfdkmdAgMBAAGjUzBRMB0GA1UdDgQWBBSQy0YakBKMSST+VgLc
        jZHaib5L4DAfBgNVHSMEGDAWgBSQy0YakBKMSST+VgLcjZHaib5L4DAPBgNVHRMB
        Af8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQC0K2XKK1sAvzHreL3ERpjGQ/lT
        gwU7/4QRgffoZqjppF7LwhqO5D1DNTj9bTiHnobQziZpZtIdj+7h9WsBfzI5RHVZ
        QGL3EwPnnbf6mNXCLbJ2jvqmkDGd+wg0v4Q9gta24f0Y8QS9QV2b8nCAN4sTEw9P
        XMudQ/ezXFsIDS92VXy+ZdGXJmgPN19Kg0F6mtWziV16dopmNQK1LDxWhIVWIhBW
        /Hwtd8gmwlovAVKCQRjvAmlS6Y6hbijcuUFUs7ux5ablyuZ8CfZ1yU9HDWy4yOrl
        hMHSm/4AkHj2D7Y9F0iRHUlNj/jeXe42OsG9HibTTPkFic7z0WAglfwxqIZd
        -----END CERTIFICATE-----
        PEM;

    /**
     * Throwaway self-signed cert whose CN is text that reads as escapes.
     */
    private const ESCAPE_LOOKALIKE_PEM = <<<'PEM'
        -----BEGIN CERTIFICATE-----
        MIIC9DCCAdygAwIBAgIUCdwUFTlrBgH/sokRt5uxpKI7DP0wDQYJKoZIhvcNAQEL
        BQAwGjEYMBYGA1UEAwwPXDYxXDY0XDZkXDY5XDZlMB4XDTI2MTEyNDAxMjMxOVoX
        DTI2MTEyNTAxMjMxOVowGjEYMBYGA1UEAwwPXDYxXDY0XDZkXDY5XDZlMIIBIjAN
        BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwwj4EevTSbhaAlWMvohrCXA0Ch99
        e9xtg2/rOeWRiTYqtstVIsLKTg3xDw9vG4WlSATcPN43eahwSfpY7rQV4dJ5kGvZ
        ejL7bXi1jEbro6W+TomP5iTqQiJoTky4Ce0WMCG2+5j9l7RBwXfksKYmpyrSEo1q
        uGlM+rkAQ17O2QbZL3faL+WwQQQAA5E1WkMenqX4vUy+Xnc2wufedKWoXkkYtPTZ
        hFmTrd92LUxjn4OpQ2KLmMEiksxf9DFOyDWxdG7f9tSdp81t0m/8rMnbPDc56jK9
        D8Cfkn0J87IZmB2G7MkZCO2A86OHPamovqOEkFK+DM0ToXNgJymy0Yq6kQIDAQAB
        ozIwMDAdBgNVHQ4EFgQUKfm0VYxlPSOiWkHe3RKHpnV+YoswDwYDVR0TAQH/BAUw
        AwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAR5tJNVO7In5bLAzHmMJL1fD3qBdTWunr
        ARBakfUZv+wszwTnP5xchh8zK0+G5uLejQGIaPBbVRYaCpLBLGT/yBBZD6oLetDD
        csbOGUlUMA3VgJVfa1W58Htw2jml5V0zVSPrBVOa59Be7zsZUQVYAtr02feyhFOm
        gsKVef0R2/qrOj8IMRKyX1E3x/eOyxu+8pFrJdnvSmbYYdrKXzAlborZRZ444pQv
        2e0dv8x/ljC7sxT6plsFtrX72fUVeNLvs/tmlo311wrTnYl9jyrvIkHgLPktH/0c
        Kc6pXWX5L+cYSveR9Wx5xt1JguPyxOTyhpMSs084RGRLuZCWl8Xpew==
        -----END CERTIFICATE-----
        PEM;

    /**
     * Throwaway self-signed cert whose subject names a registered node (CN=shared, CN=nodes, CN=edge1).
     */
    private const NODE_PEM = <<<'PEM'
        -----BEGIN CERTIFICATE-----
        MIIDJDCCAgygAwIBAgIUQHkVBaAdMVa+W36qot/M+IlkKXkwDQYJKoZIhvcNAQEL
        BQAwMTEPMA0GA1UEAwwGc2hhcmVkMQ4wDAYDVQQDDAVub2RlczEOMAwGA1UEAwwF
        ZWRnZTEwIBcNMjYxMjEzMjExMTEyWhgPMjEyNjExMTkyMTExMTJaMDExDzANBgNV
        BAMMBnNoYXJlZDEOMAwGA1UEAwwFbm9kZXMxDjAMBgNVBAMMBWVkZ2UxMIIBIjAN
        BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA5Fo4kWqmRSpz76+w61qReOkvUOyB
        QEppLk4Y7EFppj6ZX/AHTN1Bl8PNIWshSexWt0Djq+itgaHEVVty4WTBlKJIPdvl
        13g7H8wIrbOhz1QDK0UaNuVLT9jLtW5yoVrtWCddDiDtxuWx4XBy1RoTVi5RdZRC
        a+Xb/zaykCT6vDwQVVy6xu4QInvJuQDSUbnLSFqmKJwLyWW+13izhUpopuJl29RD
        6J9g7YWPKg8FEbcz3B+NS0voyQWduSyZhIp4P+YuocxbLXkSbG4wLUzQYCCpOmuv
        EBWpbhaYSvZ2BZvGzVlsczSHUK4MD6Qb5F5NFtLNQ9wHu+iPCJp8jxRF5wIDAQAB
        ozIwMDAdBgNVHQ4EFgQUCIrr67A52t9yS9xOqTDmCvwAkNMwDwYDVR0TAQH/BAUw
        AwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAw31GGrFJlnLzYGxSm+Pim+MDZJCNAbXP
        CoyaxMfTv8PJ9MAj2e9Vk6W0q7q/nppT5nZLj9SS259BJ4RnDEAuKfOLoPfR0HUO
        H75f9berLML5h+1KJaqFh2vhtoagKASjrBBd2pWjvEEq28eVRIlb2twi84aTfQah
        PZrkdutI31kaxToWIYxik/47z9HjPGKcvEvg/p1NrZL0n9yTywPld5aly77ejCrP
        mMg02eK8TdfBg95ovl0dmRAgdV4ZPXlBU/i4A45len+lB9sTnwth8b+KNNVVdegl
        1NH9d2uJyTklUKLTbtZH4W80jRTHLVkGzrPIizNUE69hXvtc6TJXiA==
        -----END CERTIFICATE-----
        PEM;

    public function test_a_subject_naming_an_entry_in_the_configuration_tree_is_refused(): void
    {
        self::assertNull((new SubjectDnCredentialMapper())->map($this->certificate(self::MANAGER_PEM)));
    }

    public function test_a_subject_naming_a_registered_node_is_refused(): void
    {
        self::assertNull((new SubjectDnCredentialMapper())->map($this->certificate(self::NODE_PEM)));
    }

    public function test_it_reverses_the_subject_into_an_ldap_dn(): void
    {
        $authzId = (new SubjectDnCredentialMapper())->map($this->certificate(self::COCN_PEM));

        self::assertNotNull($authzId);
        self::assertTrue($authzId->isType(AuthzIdType::Dn));
        self::assertSame(
            (new Dn('cn=foo,o=acme,c=us'))->normalizedString(),
            (new Dn($authzId->getValue()))->normalizedString(),
        );
    }

    public function test_it_expands_multi_valued_components_like_dc(): void
    {
        $authzId = (new SubjectDnCredentialMapper())->map($this->certificate(self::DC_PEM));

        self::assertNotNull($authzId);
        self::assertSame(
            (new Dn('cn=bar,dc=example,dc=com'))->normalizedString(),
            (new Dn($authzId->getValue()))->normalizedString(),
        );
    }

    public function test_a_repeated_type_and_a_part_with_two_attributes_keep_their_place(): void
    {
        self::assertSame(
            'dn:cn=Alice Smith,ou=Sales+uid=alice,o=Acme,ou=People,dc=com',
            (new SubjectDnCredentialMapper())->map(TestCertificate::Named->certificate())?->toString(),
        );
    }

    public function test_a_certificate_without_a_subject_is_refused(): void
    {
        $certificate = (new CertificateBuilder())
            ->addEmail('alice@example.com')
            ->build();

        self::assertNull((new SubjectDnCredentialMapper())->map($certificate));
    }

    public function test_a_subject_value_that_reads_as_an_escape_keeps_its_literal_text(): void
    {
        $authzId = (new SubjectDnCredentialMapper())->map($this->certificate(self::ESCAPE_LOOKALIKE_PEM));

        self::assertNotNull($authzId);
        self::assertSame(
            'cn=\5c61\5c64\5c6d\5c69\5c6e',
            $authzId->getValue(),
        );
        self::assertNotSame(
            (new Dn('cn=admin'))->normalizedString(),
            (new Dn($authzId->getValue()))->normalizedString(),
        );
    }

    private function certificate(string $pem): Certificate
    {
        $x509 = openssl_x509_read($pem);
        if (!$x509 instanceof OpenSSLCertificate) {
            self::fail('Failed to read the fixture certificate.');
        }

        $certificate = Certificate::fromX509($x509);
        if ($certificate === null) {
            self::fail('Failed to parse the fixture certificate.');
        }

        return $certificate;
    }
}

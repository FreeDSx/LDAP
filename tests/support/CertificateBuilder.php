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

namespace Tests\Support\FreeDSx\Ldap;

use DateTimeImmutable;
use FreeDSx\Asn1\Asn1;
use FreeDSx\Asn1\Encoders;
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Asn1\Type\SequenceType;
use FreeDSx\Asn1\Type\SetType;
use FreeDSx\Socket\Tls\Certificate;
use RuntimeException;

use function base64_encode;
use function chunk_split;
use function openssl_x509_read;

/**
 * Builds unsigned certificates with contents that openssl refuses to put in one.
 */
final class CertificateBuilder
{
    /**
     * @var list<SetType>
     */
    private array $subject = [];

    /**
     * @var list<SequenceType>
     */
    private array $extensions = [];

    private bool $hasVersion = true;

    /**
     * @param AbstractType<mixed> $value
     */
    public function addToSubject(
        string $type,
        AbstractType $value,
    ): self {
        $this->subject[] = Asn1::set(Asn1::sequence(
            Asn1::oid($type),
            $value,
        ));

        return $this;
    }

    public function addEmptyPartToSubject(): self
    {
        $this->subject[] = Asn1::set();

        return $this;
    }

    public function addEmail(
        string $address,
        bool $isCritical = false,
    ): self {
        return $this->addAlternativeName(
            Asn1::context(
                1,
                Asn1::ia5String($address),
            ),
            $isCritical,
        );
    }

    /**
     * @param AbstractType<mixed> $value
     */
    public function addPrincipalName(AbstractType $value): self
    {
        return $this->addAlternativeName(Asn1::context(
            0,
            Asn1::sequence(
                Asn1::oid('1.3.6.1.4.1.311.20.2.3'),
                Asn1::context(
                    0,
                    Asn1::sequence($value),
                ),
            ),
        ));
    }

    /**
     * Leaves out the version field and with it every alternative name.
     */
    public function inFirstVersion(): self
    {
        $this->hasVersion = false;

        return $this;
    }

    public function build(): Certificate
    {
        $encoded = Encoders::der()->encode($this->certificate());
        $read = openssl_x509_read(
            "-----BEGIN CERTIFICATE-----\n"
            . chunk_split(
                base64_encode($encoded),
                64,
                "\n",
            )
            . "-----END CERTIFICATE-----\n",
        );
        $certificate = $read === false
            ? null
            : Certificate::fromX509($read);

        return $certificate ?? throw new RuntimeException('The built certificate could not be read.');
    }

    /**
     * Each name is in an extension of its own.
     *
     * @param AbstractType<mixed> $name
     */
    private function addAlternativeName(
        AbstractType $name,
        bool $isCritical = false,
    ): self {
        $this->extensions[] = Asn1::sequence(
            Asn1::oid('2.5.29.17'),
            ...($isCritical ? [Asn1::boolean(true)] : []),
            ...[Asn1::octetString(Encoders::der()->encode(Asn1::sequence($name)))],
        );

        return $this;
    }

    private function certificate(): SequenceType
    {
        $version = Asn1::context(
            0,
            Asn1::sequence(Asn1::integer(2)),
        );
        $extensions = Asn1::context(
            3,
            Asn1::sequence(Asn1::sequence(...$this->extensions)),
        );

        return Asn1::sequence(
            Asn1::sequence(
                ...($this->hasVersion ? [$version] : []),
                ...$this->fields(),
                ...($this->hasVersion && $this->extensions !== [] ? [$extensions] : []),
            ),
            self::algorithm('1.2.840.113549.1.1.11'),
            Asn1::bitStringFromBinary('unsigned'),
        );
    }

    /**
     * @return list<AbstractType<mixed>>
     */
    private function fields(): array
    {
        return [
            Asn1::integer(1),
            self::algorithm('1.2.840.113549.1.1.11'),
            Asn1::sequence(Asn1::set(Asn1::sequence(
                Asn1::oid('2.5.4.3'),
                Asn1::utf8String('Test Issuer'),
            ))),
            Asn1::sequence(
                Asn1::utcTime(new DateTimeImmutable('2026-01-01')),
                Asn1::utcTime(new DateTimeImmutable('2046-01-01')),
            ),
            Asn1::sequence(...$this->subject),
            Asn1::sequence(
                self::algorithm('1.2.840.113549.1.1.1'),
                Asn1::bitStringFromBinary(Encoders::der()->encode(Asn1::sequence(
                    Asn1::integer(3233),
                    Asn1::integer(17),
                ))),
            ),
        ];
    }

    private static function algorithm(string $oid): SequenceType
    {
        return Asn1::sequence(
            Asn1::oid($oid),
            Asn1::null(),
        );
    }
}

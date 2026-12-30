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

namespace FreeDSx\Ldap\Server\Backend\Auth\Certificate;

use FreeDSx\Asn1\Encoders;
use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Asn1\Exception\InvalidArgumentException;
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Asn1\Type\IA5StringType;
use FreeDSx\Asn1\Type\IncompleteType;
use FreeDSx\Asn1\Type\PrintableStringType;
use FreeDSx\Asn1\Type\Utf8StringType;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\UnreadableCertificateException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Matching\StringPrep;
use FreeDSx\Ldap\Server\Config\Stored\CertificateName;
use FreeDSx\Socket\Tls\Certificate;

use function array_map;
use function array_reverse;
use function array_shift;
use function count;
use function end;
use function implode;
use function is_string;
use function preg_match;
use function preg_replace;

/**
 * The names a client certificate holds, read from its bytes because its text form can make one name look like two.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class CertificateNames
{
    private const OID_ALTERNATIVE_NAMES = '2.5.29.17';

    private const OID_PRINCIPAL_NAME = '1.3.6.1.4.1.311.20.2.3';

    private const OID_EMAIL_ADDRESS = '1.2.840.113549.1.9.1';

    // The RFC 5280 tags of the alternative names and of the extensions.
    private const TAG_OTHER_NAME = 0;

    private const TAG_EMAIL = 1;

    private const TAG_DNS_NAME = 2;

    private const TAG_EXTENSIONS = 3;

    // Where the names are among the fields that follow the version.
    private const FIELD_ISSUER = 2;

    private const FIELD_SUBJECT = 4;

    /**
     * Everything before the tag of the serial number: the two sequences around it and the version, if there is one.
     */
    private const BEFORE_SERIAL_NUMBER = '/^((?:\x30(?:[\x00-\x7F]|\x81.|\x82.{2}|\x83.{3})){2}(?:\xA0\x03\x02\x01.)?)\x02/s';

    /**
     * The types with a short name in RFC 4514, and the email address that older subjects hold.
     */
    private const TYPE_NAMES = [
        AttributeTypeOid::OID_CN => AttributeTypeOid::NAME_CN,
        AttributeTypeOid::OID_L => AttributeTypeOid::NAME_L,
        AttributeTypeOid::OID_ST => AttributeTypeOid::NAME_ST,
        AttributeTypeOid::OID_O => AttributeTypeOid::NAME_O,
        AttributeTypeOid::OID_OU => AttributeTypeOid::NAME_OU,
        AttributeTypeOid::OID_C => AttributeTypeOid::NAME_C,
        AttributeTypeOid::OID_STREET => AttributeTypeOid::NAME_STREET,
        AttributeTypeOid::OID_DC => AttributeTypeOid::NAME_DC,
        AttributeTypeOid::OID_UID => AttributeTypeOid::NAME_UID,
        self::OID_EMAIL_ADDRESS => 'emailAddress',
    ];

    /**
     * @param AbstractType<mixed> $issuer
     * @param AbstractType<mixed> $subject
     * @param array<AbstractType<mixed>> $alternativeNames
     */
    private function __construct(
        private AbstractType $issuer,
        private AbstractType $subject,
        private array $alternativeNames,
    ) {}

    /**
     * @throws UnreadableCertificateException when it is malformed or repeats its alternative names
     */
    public static function of(Certificate $certificate): self
    {
        try {
            $fields = self::fieldsOf($certificate->getEncoded());

            return new self(
                $fields[self::FIELD_ISSUER] ?? throw new UnreadableCertificateException(),
                $fields[self::FIELD_SUBJECT] ?? throw new UnreadableCertificateException(),
                self::alternativeNamesIn($fields),
            );
        } catch (EncoderException|InvalidArgumentException $e) {
            throw new UnreadableCertificateException($e);
        }
    }

    /**
     * The subject in LDAP order, empty when the certificate only holds alternative names.
     *
     * @throws UnreadableCertificateException when a part of it cannot be read
     */
    public function getSubject(): Dn
    {
        return self::dnOf($this->subject);
    }

    /**
     * The CA that signed the certificate, in LDAP order.
     *
     * @throws UnreadableCertificateException when a part of it cannot be read
     */
    public function getIssuer(): Dn
    {
        return self::dnOf($this->issuer);
    }

    /**
     * Every value the certificate holds of the kind of name.
     *
     * @return list<string>
     *
     * @throws UnreadableCertificateException when one of them cannot be read
     */
    public function getValues(CertificateName $name): array
    {
        return match ($name) {
            CertificateName::CommonName => $this->subjectValues(AttributeTypeOid::OID_CN),
            CertificateName::UserId => $this->subjectValues(AttributeTypeOid::OID_UID),
            CertificateName::Email => $this->alternativeValues(self::TAG_EMAIL),
            CertificateName::DnsName => $this->alternativeValues(self::TAG_DNS_NAME),
            CertificateName::UserPrincipalName => $this->principalNames(),
        };
    }

    /**
     * @return array<AbstractType<mixed>> The certificate's fields from its serial number on.
     *
     * @throws EncoderException
     */
    private static function fieldsOf(string $encoded): array
    {
        // Decoding the serial number is skipped because one of its size needs GMP.
        $readable = preg_replace(
            self::BEFORE_SERIAL_NUMBER,
            "\$1\x04",
            $encoded,
        );
        $fields = self::child(
            Encoders::der()->decode($readable ?? $encoded),
            0,
        )->getChildren();

        // The first version of the format has no version field.
        if (self::hasTag($fields[0] ?? null, 0)) {
            array_shift($fields);
        }

        return $fields;
    }

    /**
     * @param array<AbstractType<mixed>> $fields
     *
     * @return array<AbstractType<mixed>>
     *
     * @throws EncoderException
     */
    private static function alternativeNamesIn(array $fields): array
    {
        $found = [];

        foreach ($fields as $field) {
            if (!self::hasTag($field, self::TAG_EXTENSIONS)) {
                continue;
            }

            foreach (self::explicit($field)->getChildren() as $extension) {
                if (self::typeOf($extension) === self::OID_ALTERNATIVE_NAMES) {
                    $found[] = $extension->getChildren();
                }
            }
        }

        if ($found === []) {
            return [];
        }
        if (count($found) > 1) {
            throw new UnreadableCertificateException();
        }

        // An optional flag can precede the value.
        $value = end($found[0]);

        return $value === false
            ? throw new UnreadableCertificateException()
            : self::explicit($value)->getChildren();
    }

    /**
     * @param AbstractType<mixed> $name
     */
    private static function dnOf(AbstractType $name): Dn
    {
        // A certificate gives the most general part first.
        return new Dn(implode(
            ',',
            array_reverse(array_map(
                self::rdnOf(...),
                $name->getChildren(),
            )),
        ));
    }

    /**
     * @param AbstractType<mixed> $rdn
     */
    private static function rdnOf(AbstractType $rdn): string
    {
        if ($rdn->getChildren() === []) {
            throw new UnreadableCertificateException();
        }

        return implode(
            '+',
            array_map(
                static function (AbstractType $attribute): string {
                    $type = self::typeOf($attribute);

                    return (self::TYPE_NAMES[$type] ?? $type)
                        . '='
                        . Rdn::escape(self::stringIn(self::valueOf($attribute)));
                },
                $rdn->getChildren(),
            ),
        );
    }

    /**
     * @return list<string>
     */
    private function subjectValues(string $type): array
    {
        $values = [];

        foreach ($this->subject->getChildren() as $rdn) {
            foreach ($rdn->getChildren() as $attribute) {
                if (self::typeOf($attribute) === $type) {
                    $values[] = self::stringIn(self::valueOf($attribute));
                }
            }
        }

        return $values;
    }

    /**
     * @return list<string>
     */
    private function alternativeValues(int $tag): array
    {
        $values = [];

        foreach ($this->alternativeNames as $name) {
            if (self::hasTag($name, $tag)) {
                $values[] = self::readable(
                    $name->getValue(),
                    isAscii: true,
                );
            }
        }

        return $values;
    }

    /**
     * @return list<string>
     */
    private function principalNames(): array
    {
        $values = [];

        try {
            foreach ($this->alternativeNames as $name) {
                if (!$name instanceof IncompleteType || !self::hasTag($name, self::TAG_OTHER_NAME)) {
                    continue;
                }
                $other = Encoders::der()->complete(
                    $name,
                    AbstractType::TAG_TYPE_SEQUENCE,
                );

                if (self::typeOf($other) === self::OID_PRINCIPAL_NAME) {
                    $values[] = self::stringIn(self::explicit(self::valueOf($other)));
                }
            }
        } catch (EncoderException|InvalidArgumentException $e) {
            throw new UnreadableCertificateException($e);
        }

        return $values;
    }

    /**
     * @param AbstractType<mixed> $attribute
     */
    private static function typeOf(AbstractType $attribute): string
    {
        $type = self::child(
            $attribute,
            0,
        )->getValue();

        return is_string($type)
            ? $type
            : throw new UnreadableCertificateException();
    }

    /**
     * @param AbstractType<mixed> $attribute
     *
     * @return AbstractType<mixed>
     */
    private static function valueOf(AbstractType $attribute): AbstractType
    {
        return self::child(
            $attribute,
            1,
        );
    }

    /**
     * @param AbstractType<mixed> $value
     */
    private static function stringIn(AbstractType $value): string
    {
        return match (true) {
            $value instanceof Utf8StringType => self::readable($value->getValue()),
            $value instanceof PrintableStringType,
            $value instanceof IA5StringType => self::readable(
                $value->getValue(),
                isAscii: true,
            ),
            default => throw new UnreadableCertificateException(),
        };
    }

    /**
     * Refuses characters that matching ignores: "ad<NUL>min" would find the entry of "admin".
     */
    private static function readable(
        mixed $text,
        bool $isAscii = false,
    ): string {
        $pattern = $isAscii
            ? '/^[\x20-\x7E]+$/D'
            : '/^\P{Cc}+$/Du';

        if (!is_string($text) || preg_match($pattern, $text) !== 1 || StringPrep::dropsCharacterOf($text)) {
            throw new UnreadableCertificateException();
        }

        return $text;
    }

    /**
     * The type encoded within the value of another.
     *
     * @param AbstractType<mixed> $type
     *
     * @return AbstractType<mixed>
     *
     * @throws EncoderException
     */
    private static function explicit(AbstractType $type): AbstractType
    {
        $value = $type->getValue();

        return is_string($value)
            ? Encoders::der()->decode($value)
            : throw new UnreadableCertificateException();
    }

    /**
     * @param AbstractType<mixed> $parent
     *
     * @return AbstractType<mixed>
     */
    private static function child(
        AbstractType $parent,
        int $index,
    ): AbstractType {
        return $parent->getChild($index) ?? throw new UnreadableCertificateException();
    }

    /**
     * @param ?AbstractType<mixed> $type
     */
    private static function hasTag(
        ?AbstractType $type,
        int $tag,
    ): bool {
        return $type?->getTagClass() === AbstractType::TAG_CLASS_CONTEXT_SPECIFIC
            && $type->getTagNumber() === $tag;
    }
}

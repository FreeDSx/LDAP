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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Section;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\CertificateMapping;
use FreeDSx\Ldap\Server\Config\Stored\CertificateName;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\ServerOptions;

use function array_column;
use function array_keys;
use function array_map;
use function explode;
use function implode;
use function sprintf;
use function strcasecmp;

/**
 * Who may bind, how and over what connection, held in its own cn=shared entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AuthSection implements ConfigSectionInterface
{
    public const SASL_MECHANISM = 'freeDSxAuthSaslMechanism';

    private const OBJECT_CLASS = 'freeDSxAuth';

    private const REQUIRED = 'freeDSxAuthRequired';

    private const ALLOW_ANONYMOUS = 'freeDSxAuthAllowAnonymous';

    private const CONFIDENTIALITY = 'freeDSxAuthConfidentiality';

    private const FINGERPRINT_REQUIRED = 'freeDSxAuthFingerprintRequired';

    private const CERTIFICATE_MAPPING = 'freeDSxAuthCertificateMapping';

    /**
     * Held once, since every modify the server handles is compared against it.
     */
    private Dn $dn;

    /**
     * @param ListenerProtection $protection Whether the listener can satisfy a confidentiality requirement.
     */
    public function __construct(private ListenerProtection $protection)
    {
        $this->dn = ConfigDn::Auth->dn();
    }

    public function dn(): Dn
    {
        return $this->dn;
    }

    public function settings(): array
    {
        return [
            self::REQUIRED,
            self::ALLOW_ANONYMOUS,
            self::CONFIDENTIALITY,
            self::SASL_MECHANISM,
            self::FINGERPRINT_REQUIRED,
            self::CERTIFICATE_MAPPING,
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        return $this->entryOf(ServedSettings::ofOptions($options));
    }

    public function entryOf(ServedSettings $settings): Entry
    {
        $auth = $settings->auth;
        $mechanisms = array_map(
            static fn(SaslMechanism $mechanism): string => $mechanism->value,
            $auth->getSaslMechanisms(),
        );
        $mapping = $auth->getCertificateMapping();

        return Entry::fromArray(
            ConfigDn::Auth->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ObjectClassOid::NAME_FREEDSX_SERVER_CONFIG,
                    self::OBJECT_CLASS,
                ],
                'cn' => ['auth'],
                self::REQUIRED => [SettingValues::fromBoolean($auth->isRequireAuthentication())],
                self::ALLOW_ANONYMOUS => [SettingValues::fromBoolean($auth->isAllowAnonymous())],
                self::CONFIDENTIALITY => [self::confidentialityValue($auth->getRequireConfidentiality())],
                ...($mechanisms === [] ? [] : [self::SASL_MECHANISM => $mechanisms]),
                self::FINGERPRINT_REQUIRED => [SettingValues::fromBoolean($auth->isRequireCertificateFingerprint())],
                ...($mapping === null ? [] : [self::CERTIFICATE_MAPPING => [self::certificateMappingValue($mapping)]]),
            ],
        );
    }

    public function storedOver(
        ServedSettings $settings,
        Entry $entry,
    ): ServedSettings {
        return $settings->with(auth: $this->settingsOf($entry));
    }

    /**
     * An absent setting takes its default, apart from the SASL mechanisms, where storing none allows none.
     *
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function settingsOf(Entry $entry): AuthSettings
    {
        $values = new SettingValues($entry);
        $defaults = new AuthSettings();

        return new AuthSettings(
            $values->boolean(self::REQUIRED) ?? $defaults->isRequireAuthentication(),
            $values->boolean(self::ALLOW_ANONYMOUS) ?? $defaults->isAllowAnonymous(),
            self::confidentialityIn($values) ?? $defaults->getRequireConfidentiality(),
            self::saslMechanismsIn($values),
            $values->boolean(self::FINGERPRINT_REQUIRED) ?? $defaults->isRequireCertificateFingerprint(),
            self::certificateMappingOf($entry),
        );
    }

    /**
     * Checks the form of the stored value and leaves the schema to the caller.
     *
     * @throws InvalidArgumentException when the entry holds anything but one certificate name and attribute
     */
    public static function certificateMappingOf(Entry $entry): ?CertificateMapping
    {
        $value = (new SettingValues($entry))->one(self::CERTIFICATE_MAPPING);

        if ($value === null) {
            return null;
        }
        [$givenName, $attribute] = [
            ...explode(
                '=',
                $value,
                2,
            ),
            '',
        ];

        foreach (CertificateName::cases() as $name) {
            if (strcasecmp($name->value, $givenName) === 0) {
                return new CertificateMapping(
                    $name,
                    $attribute,
                );
            }
        }

        throw new InvalidArgumentException(sprintf(
            'The attribute "%s" must hold one of %s, then "=" and an attribute.',
            self::CERTIFICATE_MAPPING,
            implode(
                ', ',
                array_column(
                    CertificateName::cases(),
                    'value',
                ),
            ),
        ));
    }

    /**
     * Also refuses a confidentiality requirement the listener could never satisfy, as it would refuse the manager too.
     */
    public function assertValid(Entry $entry): void
    {
        $confidentiality = $this->settingsOf($entry)->getRequireConfidentiality();

        if ($confidentiality === ConfidentialityRequirement::None || $this->protection->canProtectConnections()) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The attribute "%s" needs a listener that can protect a connection; configure TLS or a unix socket first.',
            self::CONFIDENTIALITY,
        ));
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function confidentialityIn(SettingValues $values): ?ConfidentialityRequirement
    {
        $requirements = [];
        foreach (ConfidentialityRequirement::cases() as $requirement) {
            $requirements[self::confidentialityValue($requirement)] = $requirement;
        }

        $word = $values->word(
            self::CONFIDENTIALITY,
            array_keys($requirements),
        );

        return $word === null
            ? null
            : $requirements[$word];
    }

    /**
     * @return list<SaslMechanism>
     *
     * @throws InvalidArgumentException
     */
    private static function saslMechanismsIn(SettingValues $values): array
    {
        return array_map(
            SaslMechanism::from(...),
            $values->words(
                self::SASL_MECHANISM,
                array_column(
                    SaslMechanism::cases(),
                    'value',
                ),
            ),
        );
    }

    private static function certificateMappingValue(CertificateMapping $mapping): string
    {
        return $mapping->getName()->value . '=' . $mapping->getAttribute();
    }

    private static function confidentialityValue(ConfidentialityRequirement $requirement): string
    {
        return match ($requirement) {
            ConfidentialityRequirement::None => 'none',
            ConfidentialityRequirement::CredentialBind => 'credentialBind',
            ConfidentialityRequirement::AllOperations => 'allOperations',
        };
    }
}

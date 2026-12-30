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

namespace FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\SaslMechanism;

use function array_filter;
use function array_values;
use function in_array;

/**
 * Who may use the server and over what connection.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AuthSettings
{
    public const DEFAULT_REQUIRE_AUTHENTICATION = true;

    public const DEFAULT_ALLOW_ANONYMOUS = false;

    public const DEFAULT_REQUIRE_CONFIDENTIALITY = ConfidentialityRequirement::None;

    public const DEFAULT_SASL_MECHANISMS = [SaslMechanism::External];

    public const DEFAULT_REQUIRE_CERTIFICATE_FINGERPRINT = true;

    /**
     * @var list<SaslMechanism>
     */
    private array $saslMechanisms;

    /**
     * @param list<SaslMechanism> $saslMechanisms Those a bind may use, where any not listed is refused.
     * @param bool $requireCertificateFingerprint Whether a certificate logs in only to an entry holding its fingerprint.
     * @param ?CertificateMapping $certificateMapping How a certificate finds its entry, or null for the DN in its subject.
     */
    public function __construct(
        private bool $requireAuthentication = self::DEFAULT_REQUIRE_AUTHENTICATION,
        private bool $allowAnonymous = self::DEFAULT_ALLOW_ANONYMOUS,
        private ConfidentialityRequirement $requireConfidentiality = self::DEFAULT_REQUIRE_CONFIDENTIALITY,
        array $saslMechanisms = self::DEFAULT_SASL_MECHANISMS,
        private bool $requireCertificateFingerprint = self::DEFAULT_REQUIRE_CERTIFICATE_FINGERPRINT,
        private ?CertificateMapping $certificateMapping = null,
    ) {
        // One order whatever was given, as two lists of the same mechanisms are the same setting.
        $this->saslMechanisms = array_values(array_filter(
            SaslMechanism::cases(),
            static fn(SaslMechanism $mechanism): bool => in_array(
                $mechanism,
                $saslMechanisms,
                true,
            ),
        ));
    }

    public function isRequireAuthentication(): bool
    {
        return $this->requireAuthentication;
    }

    public function isAllowAnonymous(): bool
    {
        return $this->allowAnonymous;
    }

    /**
     * What is refused over a connection that is neither TLS nor a unix socket.
     */
    public function getRequireConfidentiality(): ConfidentialityRequirement
    {
        return $this->requireConfidentiality;
    }

    /**
     * EXTERNAL is offered only where the listener verifies client certificates.
     *
     * @return list<SaslMechanism>
     */
    public function getSaslMechanisms(): array
    {
        return $this->saslMechanisms;
    }

    /**
     * An entry that holds fingerprints admits only those certificates either way.
     */
    public function isRequireCertificateFingerprint(): bool
    {
        return $this->requireCertificateFingerprint;
    }

    /**
     * Null uses the DN in the certificate's subject.
     */
    public function getCertificateMapping(): ?CertificateMapping
    {
        return $this->certificateMapping;
    }
}

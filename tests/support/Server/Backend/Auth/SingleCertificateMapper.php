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

namespace Tests\Support\FreeDSx\Ldap\Server\Backend\Auth;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateNames;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\ExternalCredentialMapperInterface;
use FreeDSx\Ldap\Server\Config\Stored\CertificateName;
use FreeDSx\Socket\Tls\Certificate;

/**
 * Maps the one certificate an operator chose to one entry, the way a certificate-only manager is configured.
 */
final readonly class SingleCertificateMapper implements ExternalCredentialMapperInterface
{
    public function __construct(
        private string $commonName,
        private string $dn,
    ) {}

    public function map(Certificate $certificate): ?AuthzId
    {
        $commonNames = CertificateNames::of($certificate)->getValues(CertificateName::CommonName);

        return $commonNames === [$this->commonName]
            ? AuthzId::fromDn(new Dn($this->dn))
            : null;
    }
}

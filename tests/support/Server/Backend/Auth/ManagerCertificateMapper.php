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
use FreeDSx\Ldap\Server\Backend\Auth\ExternalCredentialMapperInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Manager\ManagerEntry;
use FreeDSx\Socket\Tls\Certificate;

/**
 * Maps the one certificate an operator chose to the manager, the way a certificate-only manager is configured.
 */
final readonly class ManagerCertificateMapper implements ExternalCredentialMapperInterface
{
    public function __construct(private string $commonName) {}

    public function map(Certificate $certificate): ?AuthzId
    {
        return ($certificate->getSubject()['CN'] ?? null) === $this->commonName
            ? AuthzId::fromDn(new Dn(ManagerEntry::DN))
            : null;
    }
}

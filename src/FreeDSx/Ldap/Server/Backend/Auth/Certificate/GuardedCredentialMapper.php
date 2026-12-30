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

use FreeDSx\Ldap\Exception\UnreadableCertificateException;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Logging\CertificateRefusedReason;
use FreeDSx\Socket\Tls\Certificate;

/**
 * Refuses a certificate when the mapper it wraps cannot read a name in it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class GuardedCredentialMapper implements ExternalCredentialMapperInterface
{
    public function __construct(
        private ExternalCredentialMapperInterface $mapper,
        private CertificateRefusals $refusals,
    ) {}

    public function map(Certificate $certificate): ?AuthzId
    {
        try {
            return $this->mapper->map($certificate);
        } catch (UnreadableCertificateException) {
            $this->refusals->record(
                $certificate,
                CertificateRefusedReason::UnreadableName,
            );

            return null;
        }
    }
}

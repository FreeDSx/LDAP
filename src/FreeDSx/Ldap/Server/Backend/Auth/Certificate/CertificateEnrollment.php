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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Logging\CertificateRefusedReason;
use FreeDSx\Socket\Tls\Certificate;

use function in_array;

/**
 * Decides whether a certificate may log in as an entry, by the fingerprints the entry holds.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CertificateEnrollment
{
    public function __construct(
        private AuthSettings $settings,
        private CertificateRefusals $refusals,
    ) {}

    public function admits(
        Certificate $certificate,
        Entry $entry,
    ): bool {
        $enrolled = $entry
            ->get(
                AttributeTypeOid::NAME_FREEDSX_CERTIFICATE_FINGERPRINT,
                strict: true,
            )
            ?->getValues() ?? [];

        if ($enrolled === []) {
            return $this->admitsWithoutFingerprint(
                $certificate,
                $entry->getDn(),
            );
        }
        if (in_array($certificate->getFingerprint(), $enrolled, true)) {
            return true;
        }
        $this->refusals->record(
            $certificate,
            CertificateRefusedReason::OtherFingerprint,
            $entry->getDn(),
        );

        return false;
    }

    private function admitsWithoutFingerprint(
        Certificate $certificate,
        Dn $account,
    ): bool {
        if (!$this->settings->isRequireCertificateFingerprint()) {
            return true;
        }
        $this->refusals->record(
            $certificate,
            CertificateRefusedReason::NoFingerprint,
            $account,
        );

        return false;
    }
}

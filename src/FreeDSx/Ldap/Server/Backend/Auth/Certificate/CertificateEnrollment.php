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
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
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
    private const REASON_NO_FINGERPRINT = 'no_fingerprint';

    private const REASON_OTHER_FINGERPRINT = 'other_fingerprint';

    public function __construct(
        private AuthSettings $settings,
        private EventLogger $eventLogger,
    ) {}

    public function admits(
        Certificate $certificate,
        Entry $entry,
    ): bool {
        $presented = $certificate->getFingerprint();
        $enrolled = $entry
            ->get(
                AttributeTypeOid::NAME_FREEDSX_CERTIFICATE_FINGERPRINT,
                strict: true,
            )
            ?->getValues() ?? [];

        if ($enrolled === []) {
            return $this->admitsWithoutFingerprint(
                $presented,
                $entry->getDn(),
            );
        }
        if (in_array($presented, $enrolled, true)) {
            return true;
        }
        $this->recordRefusal(
            $presented,
            $entry->getDn(),
            self::REASON_OTHER_FINGERPRINT,
        );

        return false;
    }

    private function admitsWithoutFingerprint(
        string $presented,
        Dn $account,
    ): bool {
        if (!$this->settings->isRequireCertificateFingerprint()) {
            return true;
        }
        $this->recordRefusal(
            $presented,
            $account,
            self::REASON_NO_FINGERPRINT,
        );

        return false;
    }

    private function recordRefusal(
        string $presented,
        Dn $account,
        string $reason,
    ): void {
        $this->eventLogger->record(
            ServerEvent::CertificateRefused,
            [
                EventContext::DN => $account->toString(),
                EventContext::REASON => $reason,
                EventContext::FINGERPRINT => $presented,
            ],
        );
    }
}

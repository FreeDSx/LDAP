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
use FreeDSx\Ldap\Server\Logging\CertificateRefusedReason;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Socket\Tls\Certificate;

/**
 * Records each client certificate that is refused and why.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CertificateRefusals
{
    public function __construct(
        private EventLogger $eventLogger,
    ) {}

    /**
     * @param ?Dn $account The entry that refused it, or null when none was found.
     */
    public function record(
        Certificate $certificate,
        CertificateRefusedReason $reason,
        ?Dn $account = null,
    ): void {
        $context = [
            EventContext::REASON => $reason->value,
            EventContext::FINGERPRINT => $certificate->getFingerprint(),
        ];

        if ($account !== null) {
            $context[EventContext::DN] = $account->toString();
        }

        $this->eventLogger->record(
            ServerEvent::CertificateRefused,
            $context,
        );
    }
}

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

namespace FreeDSx\Ldap\Server\Logging;

/**
 * Why the server refused to log a client certificate in.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum CertificateRefusedReason: string
{
    /**
     * The entry holds no fingerprint where one is required.
     */
    case NoFingerprint = 'no_fingerprint';

    /**
     * The entry only holds the fingerprints of other certificates.
     */
    case OtherFingerprint = 'other_fingerprint';

    /**
     * No entry holds a name of the certificate.
     */
    case NoMatch = 'no_match';

    /**
     * Several entries hold a name of the certificate, and not exactly one of them its fingerprint.
     */
    case SeveralMatches = 'several_matches';

    /**
     * The mapping names an attribute the server cannot find an entry by.
     */
    case UnusableAttribute = 'unusable_attribute';

    /**
     * The certificate holds a name that cannot be read safely.
     */
    case UnreadableName = 'unreadable_name';
}

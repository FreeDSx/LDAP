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

/**
 * A kind of name a client certificate can hold, in its subject or among its alternative names.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum CertificateName: string
{
    case CommonName = 'commonName';

    case UserId = 'userId';

    case Email = 'email';

    case UserPrincipalName = 'userPrincipalName';

    case DnsName = 'dnsName';
}

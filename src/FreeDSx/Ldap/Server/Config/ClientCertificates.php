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

namespace FreeDSx\Ldap\Server\Config;

/**
 * What the server asks of a client's certificate when TLS is negotiated.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ClientCertificates
{
    /**
     * Clients are never asked for one.
     */
    case None;

    /**
     * A client may go without one, but an untrusted one is refused.
     */
    case Optional;

    /**
     * Only a client with a trusted one is let in.
     */
    case Required;

    /**
     * Whether clients are asked for a certificate, and refused when it is not trusted.
     */
    public function areVerified(): bool
    {
        return $this !== self::None;
    }
}

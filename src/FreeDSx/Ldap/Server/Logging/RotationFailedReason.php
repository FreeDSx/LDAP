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
 * Why a replica did not change its own password when asked to.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum RotationFailedReason: string
{
    /**
     * The replica does not bind by a password it can change, such as with a certificate.
     */
    case BindNotRotatable = 'bind_not_rotatable';

    /**
     * The connection to the primary is not encrypted, or its certificate is not verified.
     */
    case UpstreamUnprotected = 'upstream_unprotected';

    /**
     * The primary could not be reached, or refused the change.
     */
    case Error = 'error';
}

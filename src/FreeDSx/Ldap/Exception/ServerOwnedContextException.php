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

namespace FreeDSx\Ldap\Exception;

use FreeDSx\Ldap\Entry\Dn;

use function sprintf;

/**
 * Thrown when a replica is sent an entry within a naming context the server owns, such as its own cn=config.
 */
class ServerOwnedContextException extends RuntimeException
{
    public function __construct(public readonly Dn $dn)
    {
        parent::__construct(sprintf(
            'The replicated entry "%s" lies within a naming context the server owns.',
            $dn->toString(),
        ));
    }
}

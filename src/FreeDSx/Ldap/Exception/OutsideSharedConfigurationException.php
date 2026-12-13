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
 * Thrown when the sync of the shared configuration is sent an entry outside cn=shared.
 */
class OutsideSharedConfigurationException extends RuntimeException
{
    public function __construct(public readonly Dn $dn)
    {
        parent::__construct(sprintf(
            'The replicated entry "%s" lies outside the shared configuration.',
            $dn->toString(),
        ));
    }
}

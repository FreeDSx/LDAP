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

namespace FreeDSx\Ldap\Server\Backend\Storage\Exception;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\RuntimeException;

use function sprintf;

/**
 * Thrown when storage is asked to hold an entry that lies outside every naming context the server declares.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class OutsideNamingContextException extends RuntimeException
{
    public function __construct(public readonly Dn $dn)
    {
        parent::__construct(sprintf(
            'The entry "%s" lies outside every declared naming context.',
            $dn->toString(),
        ));
    }
}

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
 * Thrown when storage is asked to move an entry into another naming context than the one it is stored in.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class CrossContextMoveException extends RuntimeException
{
    /**
     * @param Dn $dn Where the move would have put the entry.
     */
    public function __construct(
        Dn $from,
        public readonly Dn $dn,
    ) {
        parent::__construct(sprintf(
            'The entry "%s" cannot move to "%s" in another naming context.',
            $from->toString(),
            $dn->toString(),
        ));
    }
}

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
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use Throwable;

use function sprintf;

/**
 * Raised when a stored subtree specification cannot be parsed, which leaves the subentries governing an entry unknown.
 *
 * @internal
 */
class UnreadableSubentryException extends OperationException
{
    public function __construct(
        private readonly Dn $subentryDn,
        ?Throwable $previous = null,
    ) {
        parent::__construct(
            sprintf(
                'A stored "%s" value could not be parsed.',
                AttributeTypeOid::NAME_SUBTREE_SPECIFICATION,
            ),
            ResultCode::OTHER,
            $previous,
        );
    }

    public function getSubentryDn(): Dn
    {
        return $this->subentryDn;
    }
}

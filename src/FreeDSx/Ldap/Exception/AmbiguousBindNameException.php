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

use FreeDSx\Ldap\Operation\ResultCode;

use function sprintf;

/**
 * A bind name that matches more than one entry, which a bind refuses as it does a name matching none.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class AmbiguousBindNameException extends OperationException
{
    public function __construct(string $attribute)
    {
        parent::__construct(
            sprintf(
                'Ambiguous identity: multiple entries match on the "%s" attribute.',
                $attribute,
            ),
            ResultCode::OTHER,
        );
    }
}

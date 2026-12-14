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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Exception\OperationException;

/**
 * A self modify refused at a userPassword delete whose cleartext value verified as no stored password.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PasswordGuessRefusedException extends OperationException
{
    public function __construct(OperationException $refusal)
    {
        parent::__construct(
            $refusal->getMessage(),
            $refusal->getCode(),
            $refusal,
            $refusal->getMatchedDn(),
            $refusal->controls(),
        );
    }
}

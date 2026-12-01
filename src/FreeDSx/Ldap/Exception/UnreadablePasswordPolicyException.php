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
use Throwable;

/**
 * Raised when the password policy governing an entry exists but cannot be used.
 *
 * @internal
 */
class UnreadablePasswordPolicyException extends OperationException
{
    public function __construct(
        private readonly Dn $policyDn,
        ?Throwable $previous = null,
    ) {
        parent::__construct(
            'The password policy governing the entry could not be read.',
            ResultCode::OTHER,
            $previous,
        );
    }

    public function getPolicyDn(): Dn
    {
        return $this->policyDn;
    }
}

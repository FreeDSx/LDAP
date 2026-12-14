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

use FreeDSx\Ldap\Exception\OperationException;

/**
 * A modify refused at one of its changes, answering as that change's refusal does.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ChangeRefusedException extends OperationException
{
    public function __construct(
        public readonly int|string $changeKey,
        OperationException $refusal,
    ) {
        parent::__construct(
            $refusal->getMessage(),
            $refusal->getCode(),
            $refusal,
            $refusal->getMatchedDn(),
            $refusal->controls(),
        );
    }
}

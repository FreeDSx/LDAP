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
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;

/**
 * Thrown when an access rule refuses a request.
 *
 * Note: The rule's name is only for the server's log.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class AccessDeniedException extends OperationException
{
    /**
     * @param ?string $rule The name of the rule that refused the request, null when it has none.
     */
    public function __construct(
        private readonly ?string $rule,
        string $message = AccessControlInterface::ACCESS_DENIED,
    ) {
        parent::__construct(
            $message,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
        );
    }

    /**
     * The name of the rule behind a refusal, or behind the one it was rethrown for, or null when there is none.
     */
    public static function ruleBehind(OperationException $refusal): ?string
    {
        $denial = $refusal instanceof self
            ? $refusal
            : $refusal->getPrevious();

        return $denial instanceof self
            ? $denial->rule
            : null;
    }
}

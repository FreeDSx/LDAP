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

use FreeDSx\Ldap\Server\Logging\SessionEndedReason;

/**
 * Thrown when the account or node a session bound as can no longer be used, ending the session rather than one request.
 */
class SessionEndedException extends RuntimeException implements UnrecoverableExceptionInterface
{
    public function __construct(SessionEndedReason $reason)
    {
        parent::__construct($reason->diagnostic());
    }
}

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

use Throwable;

/**
 * Ends an open session that could not switch to the configuration served now.
 */
class SessionNotResumedException extends RuntimeException implements UnrecoverableExceptionInterface
{
    public function __construct(Throwable $cause)
    {
        parent::__construct(
            'The session could not switch to the changed configuration.',
            previous: $cause,
        );
    }
}

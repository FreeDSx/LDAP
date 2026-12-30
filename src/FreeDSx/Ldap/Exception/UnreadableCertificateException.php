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
 * A client certificate holds a name that cannot be read safely.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class UnreadableCertificateException extends UnexpectedValueException
{
    public function __construct(?Throwable $previous = null)
    {
        parent::__construct(
            'The client certificate holds a name that cannot be read.',
            previous: $previous,
        );
    }
}

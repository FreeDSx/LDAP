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

use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyReason;
use Throwable;

/**
 * Thrown when a read-only node cannot read the credential policy its own entry carries.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class CredentialPolicyUnavailableException extends RuntimeException
{
    public function __construct(
        public readonly CredentialPolicyReason $reason,
        ?Throwable $previous = null,
    ) {
        parent::__construct(
            'The credential policy of this node cannot be read.',
            0,
            $previous,
        );
    }
}

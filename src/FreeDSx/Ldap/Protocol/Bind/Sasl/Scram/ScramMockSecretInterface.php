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

namespace FreeDSx\Ldap\Protocol\Bind\Sasl\Scram;

use FreeDSx\Ldap\Exception\OperationException;

/**
 * The secret, shared by every server, that the SCRAM salt of a name without a credential is derived from.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ScramMockSecretInterface
{
    /**
     * @throws OperationException when the server does not hold the secret yet
     */
    public function secret(): string;
}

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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement;

/**
 * Names no position, for a server that keeps no journal a replica could sync from.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class NoForwardAcknowledgement implements ForwardAcknowledgementInterface
{
    public function position(): ?string
    {
        return null;
    }
}

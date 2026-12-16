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
 * Names where the change journal stands once a forward is taken in, for a replica to tell later entries from earlier ones.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ForwardAcknowledgementInterface
{
    /**
     * The journal position encoded as a sync cookie, or null when the server keeps no journal to name one in.
     */
    public function position(): ?string;
}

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

use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;

/**
 * Names the journal's latest position in the cookie form a replica's sync already reads.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class JournalForwardAcknowledgement implements ForwardAcknowledgementInterface
{
    public function __construct(private readonly SyncCheckpoints $checkpoints) {}

    public function position(): string
    {
        return $this->checkpoints->cookieAt(
            $this->checkpoints->latestSeq(),
            '',
        );
    }
}

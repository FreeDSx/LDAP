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

namespace FreeDSx\Ldap\Server\Logging;

use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;

/**
 * Why a server ended a session whose bound account or node changed after the bind.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum SessionEndedReason: string
{
    /**
     * The entry the session bound as was deleted, or replaced at its DN.
     */
    case Deleted = 'deleted';

    /**
     * An entry was stored at a DN that held none when the session bound as it.
     */
    case Replaced = 'replaced';

    /**
     * A privileged identity's entry moved away from its DN.
     */
    case Moved = 'moved';

    case Disabled = 'disabled';

    case NotYetValid = 'not_yet_valid';

    case NoLongerValid = 'no_longer_valid';

    /**
     * The entry the session bound as could not be read when it was tied to the session.
     */
    case Unverified = 'unverified';

    /**
     * The identity the session authenticated as is no longer granted the one it acts as.
     */
    case NotAuthorized = 'not_authorized';

    /**
     * The node the session bound as is refused, for a reason logged with the refusal itself.
     */
    case NodeRefused = 'node_refused';

    /**
     * The reason an account state ends a session, or null when it does not.
     */
    public static function forState(AccountState $state): ?self
    {
        return match ($state) {
            AccountState::Disabled => self::Disabled,
            AccountState::NotYetValid => self::NotYetValid,
            AccountState::NoLongerValid => self::NoLongerValid,
            default => null,
        };
    }

    public function diagnostic(): string
    {
        return match ($this) {
            self::Deleted => 'The account bound to this session no longer exists.',
            self::Replaced => 'The account bound to this session was replaced.',
            self::Unverified => 'The account bound to this session could not be verified.',
            self::Moved => 'The account bound to this session was moved.',
            self::Disabled => 'The account bound to this session was disabled.',
            self::NotYetValid, self::NoLongerValid => 'The account bound to this session is outside its validity period.',
            self::NotAuthorized => 'The grant this session acts under was withdrawn.',
            self::NodeRefused => 'The node bound to this session can no longer use it.',
        };
    }
}

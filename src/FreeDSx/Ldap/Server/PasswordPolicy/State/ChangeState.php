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

namespace FreeDSx\Ldap\Server\PasswordPolicy\State;

use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\PasswordPolicy\HistoryEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;

/**
 * An account's previous passwords and whether it must change its password.
 *
 * @internal
 */
readonly class ChangeState
{
    /**
     * @param list<HistoryEntry> $history
     */
    public function __construct(
        public array $history = [],
        public int $unreadableHistoryValues = 0,
        public bool $mustChange = false,
    ) {}

    /**
     * A history value that does not decode is left out, to be dropped by the next password change.
     *
     * @throws PasswordPolicyException when pwdReset is neither TRUE nor FALSE.
     */
    public static function fromAttributes(StateAttributes $attributes): self
    {
        $values = $attributes->values(PasswordPolicyOid::NAME_PWD_HISTORY);
        $history = [];

        foreach ($values as $raw) {
            try {
                $history[] = HistoryEntry::decode($raw);
            } catch (PasswordPolicyException) {
                continue;
            }
        }

        return new self(
            history: $history,
            unreadableHistoryValues: count($values) - count($history),
            mustChange: $attributes->boolean(PasswordPolicyOid::NAME_PWD_RESET) ?? false,
        );
    }

    /**
     * draft-behera-11 §7.2 requires both pwdMustChange and pwdReset to be true.
     */
    public function mustChangeUnder(PasswordPolicy $policy): bool
    {
        return $this->mustChange
            && $policy->change->mustChange === true;
    }
}

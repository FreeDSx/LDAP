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

namespace FreeDSx\Ldap\Protocol\Authorization;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\ManagerElevation;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Decides whether another identity may act as an entry, which neither the manager nor an unusable account allows.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ProxyTargetPolicy
{
    /**
     * Password-derived states are left out, as acting as an account presents none of its passwords.
     */
    private const STATE_ATTRIBUTES = [
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_START_TIME,
        PasswordPolicyOid::NAME_PWD_END_TIME,
    ];

    public function __construct(
        private AccountStateEvaluator $accountStates,
        private ManagerElevation $elevation,
    ) {}

    public function refuses(Entry $entry): bool
    {
        if ($this->elevation->isManager($entry->getDn())) {
            return true;
        }

        try {
            $state = UserPasswordState::fromEntry(self::stateOf($entry));
        } catch (OperationException) {
            // An unreadable disable or window fails closed.
            return true;
        }

        return !$this->accountStates
            ->ungovernedStateOf($state)
            ->allowsBind();
    }

    private static function stateOf(Entry $entry): Entry
    {
        $attributes = [];

        foreach (self::STATE_ATTRIBUTES as $name) {
            $attribute = $entry->get($name);

            if ($attribute !== null) {
                $attributes[] = $attribute;
            }
        }

        return new Entry(
            $entry->getDn(),
            ...$attributes,
        );
    }
}

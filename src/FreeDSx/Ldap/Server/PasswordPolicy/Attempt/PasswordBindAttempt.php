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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Attempt;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Inputs for a single bind, or a check of an account's old password, being evaluated against the password policy.
 */
final readonly class PasswordBindAttempt
{
    /**
     * @param string $uuid The entryUUID of the entry the bind read.
     * @param ?TokenInterface $actor The identity checking an old password, absent for a bind.
     */
    public function __construct(
        public string $name,
        public Dn $dn,
        public string $uuid,
        public UserPasswordState $state,
        public PasswordPolicy $policy,
        public ?TokenInterface $actor = null,
    ) {}

    /**
     * Who an event about the attempt names: the actor, carrying any proxying identity, or else the name it bound with.
     *
     * @return TokenInterface|array<string, string>
     */
    public function subject(): TokenInterface|array
    {
        return $this->actor ?? [EventContext::USERNAME => $this->name];
    }
}

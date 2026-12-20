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

namespace FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

/**
 * Which of a policy's group kinds one account is in.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccountMemberships
{
    public function __construct(
        public bool $isDenied,
        public bool $isAllowed,
        public bool $isAdministrator,
    ) {}
}

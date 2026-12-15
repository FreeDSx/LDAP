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

namespace FreeDSx\Ldap\Server\PasswordModify\NewPassword;

use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordChangeDecision;
use SensitiveParameter;

/**
 * A new password ready to store, with what the password policy records alongside it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PreparedPassword
{
    /**
     * @param ?string $generated The password the server generated, or null when the requester supplied one.
     */
    public function __construct(
        public string $encoded,
        #[SensitiveParameter]
        public ?string $generated,
        public PasswordChangeDecision $decision,
    ) {}
}

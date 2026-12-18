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

use FreeDSx\Ldap\Entry\Dn;

/**
 * Decides whether an account may authenticate or be assumed on this server.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface CredentialPolicyGateInterface
{
    /**
     * Whether the account is refused, which every caller answers as it would an unknown name.
     */
    public function refuses(Dn $account): bool;

    /**
     * Forgets the decisions made so far, as a policy or a membership may have changed before the next request.
     */
    public function clear(): void;
}

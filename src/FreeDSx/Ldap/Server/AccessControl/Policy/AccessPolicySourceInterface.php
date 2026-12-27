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

namespace FreeDSx\Ldap\Server\AccessControl\Policy;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;

/**
 * Reads the access policy in force now.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface AccessPolicySourceInterface
{
    /**
     * The policy, or null while the one already held is to be kept.
     *
     * @throws OperationException when the policy cannot be read
     */
    public function policy(): ?AccessControlInterface;
}

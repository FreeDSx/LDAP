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

namespace FreeDSx\Ldap\Server\Config\Stored\Access;

/**
 * The rights a job needs, given to a stored access rule under one name.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum AccessPreset: string
{
    /**
     * Every operation on the entries and writing every attribute that is not protected.
     */
    case ManageEntries = 'manageEntries';

    /**
     * Resetting passwords.
     */
    case PasswordReset = 'passwordReset';

    /**
     * Unlocking, disabling and enabling accounts, and seeing the lock on every entry.
     */
    case AccountStatus = 'accountStatus';

    /**
     * Seeing the password policy state of every entry.
     */
    case PasswordPolicyStateAccess = 'passwordPolicyStateAccess';
}

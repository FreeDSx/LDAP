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

namespace FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage;

use FreeDSx\Ldap\Entry\Entry;

/**
 * The storage service that governs how a given entry's new passwords are encoded.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PasswordStorageSelector
{
    public function serviceFor(Entry $entry): PasswordStorageService;

    /**
     * The service governing the position named by a bind name that reached no entry.
     */
    public function serviceForName(string $name): PasswordStorageService;
}

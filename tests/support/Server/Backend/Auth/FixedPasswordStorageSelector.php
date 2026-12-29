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

namespace Tests\Support\FreeDSx\Ldap\Server\Backend\Auth;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;

/**
 * A selector that returns one fixed service for every entry.
 */
final readonly class FixedPasswordStorageSelector implements PasswordStorageSelector
{
    public function __construct(private PasswordStorageService $service) {}

    public function serviceFor(Entry $entry): PasswordStorageService
    {
        return $this->service;
    }

    public function serviceForPolicy(?PasswordPolicy $policy): PasswordStorageService
    {
        return $this->service;
    }
}

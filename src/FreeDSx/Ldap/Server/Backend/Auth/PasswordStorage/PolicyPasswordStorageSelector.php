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
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;

/**
 * Picks the storage service from the scheme the entry's governing password policy names, else the default.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PolicyPasswordStorageSelector implements PasswordStorageSelector
{
    public function __construct(
        private PasswordStorageServices $services,
        private PasswordPolicyResolver $resolver,
    ) {}

    public function serviceFor(Entry $entry): PasswordStorageService
    {
        return $this->services->forScheme(
            $this->resolver->resolveFor($entry)?->storageScheme,
        );
    }

    public function serviceForName(string $name): PasswordStorageService
    {
        return $this->services->forScheme(
            $this->resolver->resolveForUnknownName($name)?->storageScheme,
        );
    }
}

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

namespace FreeDSx\Ldap\Server\Backend\Auth\NameResolver;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;

/**
 * Resolves no entry holding no password, as a replica may not have been sent it and must never charge a bind to it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class HeldPasswordBindNameResolver implements BindNameResolverInterface
{
    public function __construct(private BindNameResolverInterface $resolver) {}

    public function resolve(
        string $name,
        ReadBackendInterface $backend,
    ): ?Entry {
        $entry = $this->resolver->resolve(
            $name,
            $backend,
        );

        if ($entry === null || !$this->holdsPassword($entry)) {
            return null;
        }

        return $entry;
    }

    private function holdsPassword(Entry $entry): bool
    {
        // A value under an option such as userPassword;x is a different attribute description, never a credential.
        $values = $entry->get(
            'userPassword',
            true,
        )?->getValues() ?? [];

        foreach ($values as $value) {
            if ($value !== '') {
                return true;
            }
        }

        return false;
    }
}

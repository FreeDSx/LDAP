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
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGateInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;

/**
 * Resolves no entry for an account the credential policy refuses, which every bind then answers as an unknown name.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CredentialGatedBindNameResolver implements BindNameResolverInterface
{
    public function __construct(
        private BindNameResolverInterface $resolver,
        private CredentialPolicyGateInterface $gate,
    ) {}

    public function resolve(
        string $name,
        ReadBackendInterface $backend,
    ): ?Entry {
        $entry = $this->resolver->resolve(
            $name,
            $backend,
        );

        if ($entry === null || $this->gate->refuses($entry->getDn())) {
            return null;
        }

        return $entry;
    }
}

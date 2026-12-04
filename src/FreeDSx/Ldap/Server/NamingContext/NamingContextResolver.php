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

namespace FreeDSx\Ldap\Server\NamingContext;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;

/**
 * Resolves the live naming contexts by pairing the roots found in storage with the contexts the server declares.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NamingContextResolver
{
    public function __construct(
        private ReadEntryInterface $storage,
        private NamingContextRegistry $registry,
    ) {}

    /**
     * The naming contexts holding user data, with any the server owns for its own state left out.
     *
     * @return list<Dn>
     */
    public function userContexts(): array
    {
        $contexts = [];
        foreach ($this->storage->rootDnList() as $root) {
            if ($this->registry->isServerInternalRoot($root)) {
                continue;
            }
            $contexts[] = $root;
        }

        return $contexts;
    }
}

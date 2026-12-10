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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext;

/**
 * The naming context a subtree search reads within, and whether its base is that context's root.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NamingContextScope
{
    /**
     * @param bool $wholeContext Whether the search is based at the context's root, so its key alone selects the scope.
     */
    public function __construct(
        public int $key,
        public bool $wholeContext,
    ) {}
}

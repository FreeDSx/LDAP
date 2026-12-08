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

namespace Tests\Support\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;

/**
 * Keys the declared naming contexts in a container's storage, as a server does before its first write.
 */
final class KeyedNamingContexts
{
    public static function in(Container $container): Container
    {
        $container->get(NamingContextKeyStoreInterface::class)->mint();

        return $container;
    }
}

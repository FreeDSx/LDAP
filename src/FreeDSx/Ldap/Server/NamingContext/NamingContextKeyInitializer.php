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

use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;

/**
 * Keys each declared naming context in storage before anything is written, refusing data left under an undeclared one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class NamingContextKeyInitializer implements DirectoryInitializerInterface
{
    public function __construct(private readonly NamingContextKeyStoreInterface $keys) {}

    public function initialize(): void
    {
        $this->keys->mint();
        $this->keys->assertOnlyDeclaredInUse();
    }
}

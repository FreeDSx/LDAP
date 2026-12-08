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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability;

use FreeDSx\Ldap\Exception\RuntimeException;

/**
 * Storage that keys each entry by its naming context; every declared context needs a key before it is written.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface NamingContextKeyStoreInterface
{
    /**
     * Keys every declared naming context that has no key yet, in the caller's transaction or one of its own.
     */
    public function mint(): void;

    /**
     * @throws RuntimeException when entries are stored under a naming context that is no longer declared
     */
    public function assertOnlyDeclaredInUse(): void;

    /**
     * Removes the keys of undeclared naming contexts that no entry is stored under.
     */
    public function dropUnused(): void;
}

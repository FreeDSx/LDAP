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

namespace FreeDSx\Ldap\Server\Initialization;

/**
 * Prepares the directory before it is written or served, such as building the server's configuration tree.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface DirectoryInitializerInterface
{
    /**
     * Brings the directory to the state the server's configuration describes.
     */
    public function initialize(): void;
}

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

namespace FreeDSx\Ldap\Protocol\Session;

/**
 * Releases what a client session holds beyond its own connection once the session ends.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface SessionTeardownInterface
{
    public function tearDown(): void;

    /**
     * Ends what a request of the session still waits for, called from outside the session.
     */
    public function abort(): void;
}

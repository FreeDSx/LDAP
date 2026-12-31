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

use FreeDSx\Ldap\Container\OpenedSession;
use FreeDSx\Ldap\Protocol\RequestDispatcher;

/**
 * Continues an open session under the configuration served now.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface SessionResumerInterface
{
    /**
     * Returns what dispatches the session's next requests.
     */
    public function resume(OpenedSession $session): RequestDispatcher;
}
